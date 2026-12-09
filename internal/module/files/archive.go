package files

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"golang.org/x/sys/unix"
)

const maxExtractedTotalBytes int64 = 4 * 1024 * 1024 * 1024 // 4 GiB decompression bomb guard

func CompressPaths(sources []string, destArchive string, format string) error {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "zip", "tar.gz", "tgz", "":
	default:
		return fmt.Errorf("不支持的压缩格式 %q (支持 tar.gz / zip)", format)
	}

	dir, err := security.OpenTrustedDir(filepath.Dir(destArchive))
	if err != nil {
		return err
	}
	defer dir.Close()
	fd, leaf := int(dir.Fd()), filepath.Base(destArchive)
	var existing unix.Stat_t
	var hasDestination bool
	if err := unix.Fstatat(fd, leaf, &existing, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		hasDestination = true
		if existing.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("压缩输出目标必须是普通文件")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	out, err := createTempAt(dir, ".zp-arc-")
	if err != nil {
		return err
	}
	defer out.Close()
	committed := false
	defer func() {
		if !committed {
			_ = unix.Unlinkat(fd, out.Name(), 0)
		}
	}()
	if err := out.Chmod(0o640); err != nil {
		return err
	}
	tmpInfo, err := out.Stat()
	if err != nil {
		return err
	}
	walk := func(add func(string, os.FileInfo) (io.Writer, error)) error {
		for _, src := range sources {
			base := filepath.Base(filepath.Clean(src))
			if base == "/" {
				base = "."
			}
			err := security.WalkEntryNoFollow(src, func(dirFD int, name, rel string, st security.SafeStat) error {
				if !st.IsRegular() && !st.IsDir() {
					return nil
				}
				if hasDestination && st.Dev == uint64(existing.Dev) && st.Ino == uint64(existing.Ino) {
					return nil
				}
				file, err := security.OpenVerifiedEntry(dirFD, name, st)
				if err != nil {
					return err
				}
				defer file.Close()
				info, err := file.Stat()
				if err != nil {
					return err
				}
				if os.SameFile(info, tmpInfo) {
					return nil
				}
				entry := filepath.ToSlash(filepath.Join(base, rel))
				writer, err := add(entry, info)
				if err != nil {
					return err
				}
				if info.Mode().IsRegular() {
					_, err = io.Copy(writer, file)
				}
				return err
			})
			if err != nil {
				return err
			}
		}
		return nil
	}

	if format == "zip" {
		zw := zip.NewWriter(out)
		err = walk(func(name string, info os.FileInfo) (io.Writer, error) {
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return nil, err
			}
			hdr.Name = name
			if info.IsDir() {
				hdr.Name += "/"
			} else {
				hdr.Method = zip.Deflate
			}
			return zw.CreateHeader(hdr)
		})
		err = errors.Join(err, zw.Close())
	} else {
		gz := gzip.NewWriter(out)
		tw := tar.NewWriter(gz)
		err = walk(func(name string, info os.FileInfo) (io.Writer, error) {
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return nil, err
			}
			hdr.Name = name
			if info.IsDir() {
				hdr.Name += "/"
			}
			return tw, tw.WriteHeader(hdr)
		})
		err = errors.Join(err, tw.Close(), gz.Close())
	}
	if err != nil {
		return err
	}
	inheritDirOwnership(out, dir)
	if err := out.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(fd, out.Name(), fd, leaf); err != nil {
		return err
	}
	committed = true
	return nil
}

// ExtractArchive safely extracts .zip, .tar.gz, .tgz, or .tar into destDir with strict Zip-Slip / Tar-Slip & symlink-escape prevention.
func ExtractArchive(archivePath, destDir string) error {
	dest, err := security.OpenOrCreateTrustedDir(destDir, 0o750)
	if err != nil {
		return err
	}
	defer dest.Close()
	return extractArchiveInto(archivePath, dest)
}

func extractArchiveInto(archivePath string, dest *os.File) error {
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archivePath, dest)
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractTar(archivePath, dest, true)
	case strings.HasSuffix(lower, ".tar"):
		return extractTar(archivePath, dest, false)
	default:
		return errors.New("仅支持解压 .zip、.tar.gz、.tgz 或 .tar 归档文件")
	}
}

func safeArchiveRelPath(cleanDestDir, entryName string) (string, error) {
	cleanedRel := filepath.Clean(filepath.FromSlash(entryName))
	if cleanedRel == "." || cleanedRel == "" {
		return "", nil
	}
	if filepath.IsAbs(cleanedRel) || cleanedRel == ".." || strings.HasPrefix(cleanedRel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("blocked unsafe archive entry path %q", entryName)
	}
	joined := filepath.Join(cleanDestDir, cleanedRel)
	prefix := cleanDestDir
	if !strings.HasSuffix(prefix, string(os.PathSeparator)) {
		prefix += string(os.PathSeparator)
	}
	if joined != cleanDestDir && !strings.HasPrefix(joined, prefix) {
		return "", fmt.Errorf("blocked path traversal archive entry %q", entryName)
	}
	return cleanedRel, nil
}

func extractZip(archivePath string, dest *os.File) error {
	file, err := security.OpenFileNoFollow(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(file, info.Size())
	if err != nil {
		return err
	}

	destUID, destGID, _ := openDirOwnerIDs(dest)
	var totalWritten int64
	for _, zf := range zr.File {
		relPath, err := safeArchiveRelPath(dest.Name(), zf.Name)
		if err != nil {
			return err
		}
		if relPath == "" {
			continue
		}
		if zf.FileInfo().IsDir() {
			if err := security.MkdirAllAtNoFollow(dest, relPath, 0o750, destUID, destGID); err != nil {
				return err
			}
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 {
			continue // Ignore symlinks inside archives to prevent symlink escape attacks
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		perm := zf.Mode().Perm()
		if perm == 0 {
			perm = 0o640
		}
		out, err := security.CreateFileAtNoFollow(dest, relPath, perm, destUID, destGID)
		if err != nil {
			_ = rc.Close()
			return err
		}
		rem := maxExtractedTotalBytes - totalWritten
		n, copyErr := io.Copy(out, io.LimitReader(rc, rem+1))
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		totalWritten += n
		if totalWritten > maxExtractedTotalBytes {
			return errors.New("解压内容超出最大安全体积限制 (4 GiB)")
		}
	}
	return nil
}

func extractTar(archivePath string, dest *os.File, gzipped bool) error {
	f, err := security.OpenFileNoFollow(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	var r io.Reader = f
	if gzipped {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)

	destUID, destGID, _ := openDirOwnerIDs(dest)
	var totalWritten int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		relPath, err := safeArchiveRelPath(dest.Name(), hdr.Name)
		if err != nil {
			return err
		}
		if relPath == "" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := security.MkdirAllAtNoFollow(dest, relPath, 0o750, destUID, destGID); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			perm := os.FileMode(hdr.Mode) & 0o777
			if perm == 0 {
				perm = 0o640
			}
			out, err := security.CreateFileAtNoFollow(dest, relPath, perm, destUID, destGID)
			if err != nil {
				return err
			}
			rem := maxExtractedTotalBytes - totalWritten
			n, copyErr := io.Copy(out, io.LimitReader(tr, rem+1))
			_ = out.Close()
			if copyErr != nil {
				return copyErr
			}
			totalWritten += n
			if totalWritten > maxExtractedTotalBytes {
				return errors.New("解压内容超出最大安全体积限制 (4 GiB)")
			}
		default:
			// Ignore symlinks, hardlinks, device nodes inside untrusted tarballs
			continue
		}
	}
	return nil
}
