package lifecycle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	phpMod "github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/module/website"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

const (
	ServiceName      = "zeropanel"
	encryptedMagic   = "ZPBK1\n"
	maxBackupExtract = 512 * 1024 * 1024 // 512 MB safety ceiling per file
)

var (
	ErrBackupPasswordRequired = errors.New("该备份归档已加密，请提供备份解密密码")
	ErrBackupDecryptFailed    = errors.New("备份解密失败：密码错误或归档已损坏")
	ErrInvalidBackupArchive   = errors.New("无效或不完整的面板备份归档（缺少 panel.db 或 secret.key）")
)

type BackupManifest struct {
	Version           string    `json:"version"`
	Hostname          string    `json:"hostname"`
	CreatedAt         time.Time `json:"created_at"`
	IncludesSecretKey bool      `json:"includes_secret_key"`
}

type BackupArchiveInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Encrypted bool      `json:"encrypted"`
	ModTime   time.Time `json:"mod_time"`
}

func BackupsDir(dataDir string) string {
	return filepath.Join(dataDir, "backups")
}

// ResolveBackupFile strictly validates an archive filename inside <dataDir>/backups (preventing path traversal).
func ResolveBackupFile(dataDir, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || filepath.Base(name) != name || strings.Contains(name, "..") {
		return "", errors.New("非法的备份文件名")
	}
	if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
		return "", errors.New("仅支持 .tar.gz 或 .tar.gz.enc 格式备份文件")
	}
	full := filepath.Join(BackupsDir(dataDir), name)
	return full, nil
}

// ListBackups returns local backup archives sorted newest-first.
func ListBackups(dataDir string) ([]BackupArchiveInfo, error) {
	dir := BackupsDir(dataDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupArchiveInfo{}, nil
		}
		return nil, err
	}
	var list []BackupArchiveInfo
	for _, de := range entries {
		if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		name := de.Name()
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(dir, name)
		list = append(list, BackupArchiveInfo{
			Name:      name,
			Path:      full,
			Size:      info.Size(),
			Encrypted: isFileEncrypted(full),
			ModTime:   info.ModTime().UTC(),
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ModTime.After(list[j].ModTime)
	})
	return list, nil
}

// CreateBackup produces a consistent snapshot archive (§10.6):
// panel.db (VACUUM INTO), config.toml, secret.key, identity.key, panel TLS certs, and website SSL certs.
func CreateBackup(ctx context.Context, cfgPath, password string, keepCount int) (*BackupArchiveInfo, error) {
	cfgPath = config.ResolvePath(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	backupDir := BackupsDir(cfg.Paths.DataDir)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp(backupDir, ".snap-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	db, err := store.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	snapDB := filepath.Join(tmpDir, "panel.db")
	vacErr := db.VacuumInto(snapDB)
	_ = db.Close()
	if vacErr != nil {
		return nil, vacErr
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "node"
	}
	host = sanitizeFilenameToken(host)
	now := time.Now().UTC()

	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)

	manifest := BackupManifest{
		Version:           version.Short(),
		Hostname:          host,
		CreatedAt:         now,
		IncludesSecretKey: true,
	}
	mfBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := writeBytesToTar(tw, mfBytes, "manifest.json", 0o600, now); err != nil {
		return nil, err
	}

	coreFiles := []struct {
		src      string
		tarName  string
		required bool
	}{
		{snapDB, "panel.db", true},
		{cfgPath, "config.toml", true},
		{cfg.SecretKeyPath(), "secret.key", true},
		{cfg.IdentityKeyPath(), "identity.key", false},
		{cfg.TLSCertPath(), "tls/server.crt", false},
		{cfg.TLSKeyPath(), "tls/server.key", false},
	}
	for _, it := range coreFiles {
		if _, err := os.Stat(it.src); err != nil {
			if it.required {
				return nil, fmt.Errorf("备份缺少关键文件 %s: %w", it.src, err)
			}
			continue
		}
		if err := addFileToTar(tw, it.src, it.tarName); err != nil {
			return nil, err
		}
	}

	// Include all website SSL certificates under <dataDir>/certs (§10.6)
	certsDir := filepath.Join(cfg.Paths.DataDir, "certs")
	if st, err := os.Stat(certsDir); err == nil && st.IsDir() {
		_ = filepath.Walk(certsDir, func(cur string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(certsDir, cur)
			if err != nil {
				return nil
			}
			tarName := "certs/" + filepath.ToSlash(rel)
			return addFileToTar(tw, cur, tarName)
		})
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}

	ext := ".tar.gz"
	finalPayload := tarBuf.Bytes()
	encrypted := false
	if password != "" {
		encBytes, err := encryptBackupPayload(finalPayload, password)
		if err != nil {
			return nil, err
		}
		finalPayload = encBytes
		ext = ".tar.gz.enc"
		encrypted = true
	}

	archiveName := fmt.Sprintf("zeropanel-backup-%s-%s%s", host, now.Format("20060102-150405.000"), ext)
	archivePath := filepath.Join(backupDir, archiveName)
	tmpOut := archivePath + ".tmp"
	if err := os.WriteFile(tmpOut, finalPayload, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpOut, archivePath); err != nil {
		_ = os.Remove(tmpOut)
		return nil, err
	}

	if keepCount > 0 {
		_ = PruneBackups(cfg.Paths.DataDir, keepCount)
	}

	stInfo, err := os.Stat(archivePath)
	if err != nil {
		return nil, err
	}
	return &BackupArchiveInfo{
		Name:      archiveName,
		Path:      archivePath,
		Size:      stInfo.Size(),
		Encrypted: encrypted,
		ModTime:   stInfo.ModTime().UTC(),
	}, nil
}

// PruneBackups keeps the newest keepCount backup archives and deletes older ones.
func PruneBackups(dataDir string, keepCount int) error {
	if keepCount < 1 {
		return nil
	}
	list, err := ListBackups(dataDir)
	if err != nil || len(list) <= keepCount {
		return err
	}
	for _, old := range list[keepCount:] {
		_ = os.Remove(old.Path)
	}
	return nil
}

// RestoreBackup validates and extracts a backup archive, then re-renders all configs (§10.6).
func RestoreBackup(ctx context.Context, plat system.Platform, cfgPath, archivePath, password string, manageService bool) error {
	cfgPath = config.ResolvePath(cfgPath)
	curCfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	rawBytes, err := os.ReadFile(archivePath)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(rawBytes, []byte(encryptedMagic)) {
		if password == "" {
			return ErrBackupPasswordRequired
		}
		decrypted, err := decryptBackupPayload(rawBytes, password)
		if err != nil {
			return err
		}
		rawBytes = decrypted
	}

	// 1. Extract and validate inside a staging directory first so invalid/corrupt archives never touch live state
	stageDir, err := os.MkdirTemp(curCfg.Paths.DataDir, ".restore-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)

	gz, err := gzip.NewReader(bytes.NewReader(rawBytes))
	if err != nil {
		return fmt.Errorf("解压备份失败: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	hasDB := false
	hasSecretKey := false
	var stagedCertRels []string

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("读取备份归档条目失败: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		cleanName := filepath.ToSlash(filepath.Clean("/" + hdr.Name))
		cleanName = strings.TrimPrefix(cleanName, "/")
		if cleanName == "" || strings.Contains(cleanName, "..") {
			continue
		}

		allowed := false
		switch cleanName {
		case "manifest.json", "panel.db", "config.toml", "secret.key", "identity.key", "tls/server.crt", "tls/server.key":
			allowed = true
		default:
			if strings.HasPrefix(cleanName, "certs/") {
				allowed = true
				stagedCertRels = append(stagedCertRels, strings.TrimPrefix(cleanName, "certs/"))
			}
		}
		if !allowed {
			continue
		}

		dest := filepath.Join(stageDir, filepath.FromSlash(cleanName))
		if !strings.HasPrefix(dest, stageDir+string(os.PathSeparator)) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, maxBackupExtract)); err != nil {
			_ = out.Close()
			return err
		}
		_ = out.Close()

		if cleanName == "panel.db" {
			hasDB = true
		} else if cleanName == "secret.key" {
			hasSecretKey = true
		}
	}

	if !hasDB || !hasSecretKey {
		return ErrInvalidBackupArchive
	}

	// Verify SQLite integrity of staged DB before replacing live DB
	testDB, err := store.Open(filepath.Join(stageDir, "panel.db"))
	if err != nil {
		return fmt.Errorf("备份中的数据库无法打开: %w", err)
	}
	if err := testDB.IntegrityCheck(ctx); err != nil {
		_ = testDB.Close()
		return fmt.Errorf("备份中的数据库完整性校验未通过: %w", err)
	}
	_ = testDB.Close()

	// Preserve current node paths when restoring onto a host with custom paths (e.g. migration or dev/test)
	if stagedCfgPath := filepath.Join(stageDir, "config.toml"); fileExists(stagedCfgPath) {
		if restoredCfg, err := config.Load(stagedCfgPath); err == nil {
			restoredCfg.Paths = curCfg.Paths
			_ = restoredCfg.Save(stagedCfgPath)
		}
	}

	if manageService && plat != nil && plat.Service().Name() != "none" {
		_ = plat.Service().Stop(ServiceName)
	}

	// 2. Remove stale SQLite WAL/SHM files before replacing panel.db
	_ = os.Remove(curCfg.DBPath() + "-wal")
	_ = os.Remove(curCfg.DBPath() + "-shm")

	replacePairs := []struct {
		rel  string
		dest string
		mode os.FileMode
	}{
		{"panel.db", curCfg.DBPath(), 0o600},
		{"secret.key", curCfg.SecretKeyPath(), 0o600},
		{"identity.key", curCfg.IdentityKeyPath(), 0o600},
		{"config.toml", cfgPath, 0o640},
		{"tls/server.crt", curCfg.TLSCertPath(), 0o644},
		{"tls/server.key", curCfg.TLSKeyPath(), 0o600},
	}
	for _, p := range replacePairs {
		src := filepath.Join(stageDir, filepath.FromSlash(p.rel))
		if !fileExists(src) {
			continue
		}
		if err := atomicCopyReplace(src, p.dest, p.mode); err != nil {
			return err
		}
	}

	for _, rel := range stagedCertRels {
		src := filepath.Join(stageDir, "certs", filepath.FromSlash(rel))
		dest := filepath.Join(curCfg.Paths.DataDir, "certs", filepath.FromSlash(rel))
		mode := os.FileMode(0o644)
		if strings.HasSuffix(rel, ".key") || strings.HasSuffix(rel, "privkey.pem") {
			mode = 0o600
		}
		if err := atomicCopyReplace(src, dest, mode); err != nil {
			return err
		}
	}

	// 3. Reconcile all managed system configs (Web server, PHP-FPM pools, Cron) from restored SQLite (§10.6)
	finalCfg, err := config.Load(cfgPath)
	if err == nil && plat != nil {
		if db, err := store.Open(finalCfg.DBPath()); err == nil {
			_ = ReconcileAllConfigs(ctx, plat, cfgPath, finalCfg, db)
			_ = db.Close()
		}
	}

	if manageService && plat != nil && plat.Service().Name() != "none" {
		_ = plat.Service().Start(ServiceName)
	}
	return nil
}

// ReconcileAllConfigs re-renders PHP-FPM pools, active Web server configs, and system cron jobs from SQLite (§10.6).
func ReconcileAllConfigs(ctx context.Context, plat system.Platform, cfgPath string, cfg *config.Config, st *store.Store) error {
	var firstErr error
	if err := phpMod.SyncAllFPMPools(ctx, plat, cfg, st); err != nil && firstErr == nil {
		firstErr = err
	}
	runner := sysExec.NewRunner(nil)
	webMod := website.New(plat, cfg, st, nil, runner)
	if err := webMod.ReapplyActiveConfig(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := cronMod.SyncSystemCron(ctx, plat, cfgPath, cfg, st); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func encryptBackupPayload(plain []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), salt, 2, 64*1024, 2, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, []byte(encryptedMagic))

	var out bytes.Buffer
	out.WriteString(encryptedMagic)
	out.Write(salt)
	out.Write(nonce)
	out.Write(sealed)
	return out.Bytes(), nil
}

func decryptBackupPayload(raw []byte, password string) ([]byte, error) {
	hdrLen := len(encryptedMagic) + 16 + 12
	if len(raw) <= hdrLen || !bytes.HasPrefix(raw, []byte(encryptedMagic)) {
		return nil, ErrBackupDecryptFailed
	}
	offset := len(encryptedMagic)
	salt := raw[offset : offset+16]
	offset += 16
	nonce := raw[offset : offset+12]
	offset += 12
	ciphertext := raw[offset:]

	key := argon2.IDKey([]byte(password), salt, 2, 64*1024, 2, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrBackupDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrBackupDecryptFailed
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(encryptedMagic))
	if err != nil {
		return nil, ErrBackupDecryptFailed
	}
	return plain, nil
}

func isFileEncrypted(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, len(encryptedMagic))
	n, _ := io.ReadFull(f, buf)
	return string(buf[:n]) == encryptedMagic
}

func atomicCopyReplace(src, dest string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dest + ".restore.tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func sanitizeFilenameToken(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "node"
	}
	return res
}

func writeBytesToTar(tw *tar.Writer, data []byte, tarName string, mode int64, modTime time.Time) error {
	hdr := &tar.Header{
		Name:    tarName,
		Mode:    mode,
		Size:    int64(len(data)),
		ModTime: modTime,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func addFileToTar(tw *tar.Writer, srcPath, tarName string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:    tarName,
		Mode:    int64(st.Mode().Perm()),
		Size:    st.Size(),
		ModTime: st.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}
