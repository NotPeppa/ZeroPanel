package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func profileKey(t string) string { return "backup.remote." + t }

func (s *CoreServer) backupTargets(ctx context.Context) []string {
	list := lifecycle.BackupTargets()
	for _, t := range []string{"s3", "webdav", "ftps"} {
		if _, e := s.opts.Store.GetSetting(ctx, profileKey(t)); e == nil && !slices.Contains(list, t) {
			list = append(list, t)
		}
	}
	return list
}

func (s *CoreServer) backupProfile(ctx context.Context, t string) (*lifecycle.RemoteProfile, error) {
	if !lifecycle.ValidRemote(t) {
		return nil, errors.New("无效远端类型")
	}
	key := profileKey(t)
	enc, e := s.opts.Store.GetSetting(ctx, key)
	if errors.Is(e, store.ErrNotFound) {
		return nil, nil
	}
	if e != nil || s.opts.SealBox == nil {
		return nil, errors.New("无法读取远端配置")
	}
	b, e := s.opts.SealBox.Decrypt(key, enc)
	var p lifecycle.RemoteProfile
	if e != nil || json.Unmarshal(b, &p) != nil {
		return nil, errors.New("远端配置解密失败")
	}
	return &p, nil
}

func (s *CoreServer) handleBackupProfile(w http.ResponseWriter, r *http.Request) {
	t := r.PathValue("target")
	if !lifecycle.ValidRemote(t) {
		WriteError(w, 400, "INVALID_TARGET", "无效远端类型", nil)
		return
	}
	key := profileKey(t)
	ctx := r.Context()
	claims, _ := ClaimsFromContext(ctx)
	if r.Method == http.MethodGet {
		p, e := s.backupProfile(ctx, t)
		if e != nil {
			WriteError(w, 500, "PROFILE_READ_FAILED", e.Error(), nil)
			return
		}
		if p != nil {
			p.Secret = ""
		}
		w.Header().Set("Cache-Control", "no-store")
		WriteJSON(w, 200, map[string]any{"profile": p})
		return
	}
	if r.Method == http.MethodDelete {
		if e := s.opts.Store.DeleteSetting(ctx, key); e != nil {
			WriteError(w, 500, "PROFILE_DELETE_FAILED", "删除失败", nil)
			return
		}
		_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, "backup.remote.remove", t, "success", "")
		WriteJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	var p lifecycle.RemoteProfile
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&p) != nil {
		WriteError(w, 400, "INVALID_JSON", "配置格式错误", nil)
		return
	}
	if e := p.Validate(t); e != nil {
		WriteError(w, 400, "INVALID_PROFILE", e.Error(), nil)
		return
	}
	if s.opts.SealBox == nil {
		WriteError(w, 500, "NO_MASTER_KEY", "面板主密钥不可用", nil)
		return
	}
	if _, e := lifecycle.ListRemoteBackups(ctx, t, &p); e != nil {
		WriteError(w, 400, "REMOTE_TEST_FAILED", e.Error(), nil)
		return
	}
	b, e := json.Marshal(p)
	if e == nil {
		var enc string
		enc, e = s.opts.SealBox.Encrypt(key, b)
		if e == nil {
			e = s.opts.Store.SetSetting(ctx, key, enc)
		}
	}
	if e != nil {
		WriteError(w, 500, "PROFILE_SAVE_FAILED", "加密保存远端配置失败", nil)
		return
	}
	_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, "backup.remote.configure", t, "success", "")
	WriteJSON(w, 200, map[string]bool{"ok": true})
}

func (s *CoreServer) handleInstallBackupTransport(w http.ResponseWriter, r *http.Request) {
	if !lifecycle.RcloneInstalled() {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		if s.opts.Platform == nil || s.opts.Platform.Pkg() == nil || s.opts.Platform.Pkg().Install(ctx, []string{"rclone"}, io.Discard) != nil || !lifecycle.RcloneInstalled() {
			WriteError(w, 502, "INSTALL_FAILED", "未能从当前系统软件源安装 rclone，请检查软件源与网络", nil)
			return
		}
	}
	claims, _ := ClaimsFromContext(r.Context())
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "backup.transport.install", "rclone", "success", "")
	WriteJSON(w, 200, map[string]bool{"ok": true})
}
