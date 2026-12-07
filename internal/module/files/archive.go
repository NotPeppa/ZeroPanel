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
)

const maxExtractedTotalBytes int64 = 4 * 1024 * 1024 * 1024 // 4 GiB decompression bomb guard

func CompressPaths(sources []string, destArchive string, format string) error {
	format = strings.ToLower(strings.TrimSpace(format))
	switch format {
	case "zip":
		return compressZip(sources, destArchive)
	case "tar.gz", "tgz", "":
		return compressTarGz(sources, destArchive)
	default:
		return fmt.Errorf("不支持的压缩格式 %q (支持 tar.gz / zip)", format)
	}
}

func compressTarGz(sources []string, destArchive string) error {
	out, err := os.OpenFile(destArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer out.Close()

	gz := gzip.NewWriter(out)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.Walk(src, func(cur string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if cur == destArchive {
				return nil
			}
			// Skip symlinks or archive their target safely as regular metadata
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(baseParent, cur)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				f, err := os.Open(cur)
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(tw, f)
				_ = f.Close()
				return copyErr
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func compressZip(sources []string, destArchive string) error {
	out, err := os.OpenFile(destArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer out.Close()

	zw := zip.NewWriter(out)
	defer zw.Close()

	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.Walk(src, func(cur string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if cur == destArchive || info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(baseParent, cur)
			if err != nil {
				return err
			}
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			if info.IsDir() {
				hdr.Name += "/"
			} else {
				hdr.Method = zip.Deflate
			}
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				f, err := os.Open(cur)
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(w, f)
				_ = f.Close()
				return copyErr
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// ExtractArchive safely extracts .zip, .tar.gz, .tgz, or .tar into destDir with strict Zip-Slip / Tar-Slip prevention.
func ExtractArchive(archivePath, destDir string) error {
	cleanDest := filepath.Clean(destDir)
	if err := os.MkdirAll(cleanDest, 0o750); err != nil {
		return err
	}
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archivePath, cleanDest)
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractTar(archivePath, cleanDest, true)
	case strings.HasSuffix(lower, ".tar"):
		return extractTar(archivePath, cleanDest, false)
	default:
		return errors.New("仅支持解压 .zip、.tar.gz、.tgz 或 .tar 归档文件")
	}
}

func safeArchiveJoin(cleanDestDir, entryName string) (string, error) {
	cleanedRel := filepath.Clean(filepath.FromSlash(entryName))
	if cleanedRel == "." || cleanedRel == "" {
		return cleanDestDir, nil
	}
	if filepath.IsAbs(cleanedRel) || strings.HasPrefix(cleanedRel, "..") {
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
	return joined, nil
}

func extractZip(archivePath, cleanDestDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()

	var totalWritten int64
	for _, zf := range zr.File {
		target, err := safeArchiveJoin(cleanDestDir, zf.Name)
		if err != nil {
			return err
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			inheritParentOwnership(target, cleanDestDir)
			continue
		}
		if zf.Mode()&os.ModeSymlink != 0 {
			continue // Ignore symlinks inside archives to prevent symlink escape attacks
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		perm := zf.Mode().Perm()
		if perm == 0 {
			perm = 0o640
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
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
		inheritParentOwnership(target, cleanDestDir)
	}
	return nil
}

func extractTar(archivePath, cleanDestDir string, gzipped bool) error {
	f, err := os.Open(archivePath)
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

	var totalWritten int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		target, err := safeArchiveJoin(cleanDestDir, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			inheritParentOwnership(target, cleanDestDir)
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			perm := os.FileMode(hdr.Mode) & 0o777
			if perm == 0 {
				perm = 0o640
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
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
			inheritParentOwnership(target, cleanDestDir)
		default:
			// Ignore symlinks, hardlinks, device nodes inside untrusted tarballs
			continue
		}
	}
	return nil
}
