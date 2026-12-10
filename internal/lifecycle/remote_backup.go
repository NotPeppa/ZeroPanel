package lifecycle

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only administrator-configured destinations are selectable. Never accept an rclone
// address, configuration, command, flag or credential from an HTTP request.
func backupDestination(target string) string {
	switch target {
	case "s3", "webdav", "ftps":
		return strings.TrimSpace(os.Getenv("ZP_BACKUP_" + strings.ToUpper(target) + "_DEST"))
	}
	return ""
}

func BackupTargets() []string {
	out := []string{}
	for _, t := range []string{"s3", "webdav", "ftps"} {
		if backupDestination(t) != "" {
			out = append(out, t)
		}
	}
	return out
}

var remoteArchiveName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,159}\.tar\.gz(\.enc)?$`)
var digestPrefix = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validArchiveName(name string) bool {
	return remoteArchiveName.MatchString(name) && !strings.Contains(name, "..")
}
func splitRemoteKey(key string) (string, string, bool) {
	sum, name, ok := strings.Cut(key, "--")
	return sum, name, ok && digestPrefix.MatchString(sum) && validArchiveName(name)
}

func remoteCmd(ctx context.Context, target, command, key string, profile *RemoteProfile) (*exec.Cmd, error) {
	dest := backupDestination(target)
	if profile != nil {
		dest = "zpbackup:" + profile.Directory
	}
	if dest == "" {
		return nil, errors.New("该远端未配置")
	}
	if !strings.Contains(dest, ":") || strings.HasPrefix(dest, "-") {
		return nil, errors.New("远端目标配置无效")
	}
	bin, err := exec.LookPath("rclone")
	if err != nil {
		return nil, errors.New("节点未安装 rclone")
	}
	object := dest
	if key != "" {
		if _, _, ok := splitRemoteKey(key); !ok {
			return nil, errors.New("远端归档名称无效")
		}
		if !strings.HasSuffix(object, ":") && !strings.HasSuffix(object, "/") {
			object += "/"
		}
		object += key
	}
	args := []string{"--config", "/etc/zeropanel/backup-rclone.conf", "--ask-password=false", "--retries", "1", command}
	if command == "lsf" {
		args = append(args, "--files-only", "--max-depth", "1")
	}
	var env []string
	if profile != nil {
		args[1] = os.DevNull
		extra, err := profile.environment(ctx, target, bin)
		if err != nil {
			return nil, err
		}
		env = append(os.Environ(), extra...)
	}
	cmd := exec.CommandContext(ctx, bin, append(args, "--", object)...)
	cmd.Env = env
	return cmd, nil
}

func ListRemoteBackups(ctx context.Context, target string, profile *RemoteProfile) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd, err := remoteCmd(ctx, target, "lsf", "", profile)
	if err != nil {
		return nil, err
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	rows := []string{}
	s := bufio.NewScanner(pipe)
	for s.Scan() {
		if _, _, ok := splitRemoteKey(s.Text()); ok {
			rows = append(rows, s.Text())
			if len(rows) > 10000 {
				cancel()
				_ = cmd.Wait()
				return nil, errors.New("远端归档超过一万份，请拆分备份目录")
			}
		}
	}
	if s.Err() != nil {
		cancel()
	}
	if err = cmd.Wait(); err != nil || s.Err() != nil {
		return nil, errors.New("远端列表读取失败，请检查连接和目录权限")
	}
	return rows, nil
}

const remoteBackupLimit = 512 << 20

func UploadRemoteBackup(ctx context.Context, dataDir, target, name string, profile *RemoteProfile) error {
	if !validArchiveName(name) {
		return errors.New("备份文件名无效")
	}
	path, err := ResolveBackupFile(dataDir, name)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > remoteBackupLimit {
		return errors.New("备份不存在、不是普通文件或大小超过 512 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		return errors.New("本地备份文件已变化")
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	cmd, err := remoteCmd(ctx, target, "rcat", hex.EncodeToString(hash.Sum(nil))+"--"+name, profile)
	if err != nil {
		return err
	}
	cmd.Stdin = f
	if err = cmd.Run(); err != nil {
		return errors.New("远端上传失败，本地备份未删除；请检查 rclone 配置及写入权限")
	}
	return nil
}

func importRemoteStream(dir, name, sum string, r io.Reader) error {
	if !validArchiveName(name) || !digestPrefix.MatchString(sum) {
		return errors.New("远端归档名称无效")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".remote-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, remoteBackupLimit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > remoteBackupLimit || hex.EncodeToString(h.Sum(nil)) != sum {
		return errors.New("备份大小或 SHA-256 校验失败")
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	// Atomically publish the verified archive without clobbering a local recovery point.
	if err = os.Link(tmp.Name(), filepath.Join(dir, name)); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("本地已有同名归档 %s，未覆盖", name)
	}
	return err
}

func FetchRemoteBackup(ctx context.Context, dataDir, target, key string, profile *RemoteProfile) error {
	sum, name, ok := splitRemoteKey(key)
	if !ok {
		return errors.New("远端归档名称无效")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	cmd, err := remoteCmd(ctx, target, "cat", key, profile)
	if err != nil {
		return err
	}
	// Propagate process failure to the reader before the temp file can be published.
	r, w := io.Pipe()
	cmd.Stdout = w
	done := make(chan struct{})
	go func() {
		err := cmd.Run()
		if err != nil {
			err = errors.New("远端下载失败")
		}
		w.CloseWithError(err)
		close(done)
	}()
	err = importRemoteStream(BackupsDir(dataDir), name, sum, r)
	r.Close()
	cancel()
	<-done
	return err
}
