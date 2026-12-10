package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

func (s *CoreServer) handleListBackups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfgSnap := s.settings.CurrentConfig()
	items, err := lifecycle.ListBackups(cfgSnap.Paths.DataDir)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "LIST_BACKUPS_FAILED", err.Error(), nil)
		return
	}

	autoEnabled, _ := s.opts.Store.GetSetting(ctx, "backup_auto_enabled")
	autoSched, _ := s.opts.Store.GetSetting(ctx, "backup_auto_schedule")
	if autoSched == "" {
		autoSched = "30 2 * * *"
	}
	keepStr, _ := s.opts.Store.GetSetting(ctx, "backup_keep_count")
	keep, err := strconv.Atoi(strings.TrimSpace(keepStr))
	if err != nil || keep < 1 {
		keep = 7
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"items":            items,
		"remote_targets":   s.backupTargets(ctx),
		"rclone_installed": lifecycle.RcloneInstalled(),
		"auto_enabled":     autoEnabled == "true",
		"auto_schedule":    autoSched,
		"keep_count":       keep,
	})
}

func (s *CoreServer) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Remote    string `json:"remote"`
		Password  string `json:"password"`
		KeepCount int    `json:"keep_count"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		WriteError(w, 400, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	create := func(ctx context.Context) (*lifecycle.BackupArchiveInfo, error) {
		info, err := lifecycle.CreateBackup(ctx, s.opts.ConfigPath, req.Password, req.KeepCount)
		if err == nil && req.Remote != "" {
			var profile *lifecycle.RemoteProfile
			profile, err = s.backupProfile(ctx, req.Remote)
			if err == nil {
				err = lifecycle.UploadRemoteBackup(ctx, s.settings.CurrentConfig().Paths.DataDir, req.Remote, info.Name, profile)
			}
			if err != nil {
				return info, fmt.Errorf("本地备份 %s 已生成；远端上传失败: %w", info.Name, err)
			}
		}
		return info, err
	}

	if s.opts.Tasks == nil {
		info, err := create(r.Context())
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "BACKUP_FAILED", err.Error(), nil)
			return
		}
		_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.backup", info.Name, "success", "")
		WriteJSON(w, http.StatusCreated, map[string]any{"item": info})
		return
	}

	tRec, err := s.opts.Tasks.Submit(r.Context(), "panel.backup", "backup", claims.Username, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintln(logOut, "Creating SQLite VACUUM INTO snapshot and bundling config.toml, secret.key, TLS & site certificates...")
		setProgress(30)
		info, err := create(bgCtx)
		if err != nil {
			_ = s.opts.Store.WriteAudit(bgCtx, claims.Username, claims.ClientIP, "panel.backup", "panel", "failed", err.Error())
			if s.notify != nil && s.notify.LoadPolicy(bgCtx).BackupFailEnabled {
				_, _ = s.notify.Emit(bgCtx, notify.Message{
					EventKey: "backup.failed",
					Category: "backup",
					Severity: "critical",
					Title:    "面板备份任务执行失败",
					Body:     fmt.Sprintf("创建面板一致性备份归档失败: %v", err),
				}, false)
			}
			return err
		}
		setProgress(95)
		fmt.Fprintf(logOut, "Backup created: %s (%d bytes, encrypted=%v)\n", info.Name, info.Size, info.Encrypted)
		_ = s.opts.Store.WriteAudit(bgCtx, claims.Username, claims.ClientIP, "panel.backup", info.Name, "success", fmt.Sprintf("encrypted=%v", info.Encrypted))
		if s.notify != nil && s.notify.LoadPolicy(bgCtx).BackupSuccessEnabled {
			_, _ = s.notify.Emit(bgCtx, notify.Message{
				EventKey: "backup.success." + info.Name,
				Category: "backup",
				Severity: "info",
				Title:    "面板备份已生成",
				Body:     fmt.Sprintf("备份归档 %s 已生成（大小 %d 字节，加密=%v）。", info.Name, info.Size, info.Encrypted),
			}, true)
		}
		return nil
	})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (s *CoreServer) handleRemoteBackups(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("target")
	if r.Method == http.MethodGet {
		profile, err := s.backupProfile(r.Context(), target)
		if err != nil {
			WriteError(w, 400, "PROFILE_FAILED", err.Error(), nil)
			return
		}
		items, err := lifecycle.ListRemoteBackups(r.Context(), target, profile)
		if err != nil {
			WriteError(w, 502, "REMOTE_LIST_FAILED", err.Error(), nil)
			return
		}
		WriteJSON(w, 200, map[string]any{"items": items})
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&req) != nil {
		WriteError(w, 400, "INVALID_JSON", "无效归档请求", nil)
		return
	}
	op := r.PathValue("operation")
	if op != "upload" && op != "fetch" {
		http.NotFound(w, r)
		return
	}
	dir := s.settings.CurrentConfig().Paths.DataDir
	claims, _ := ClaimsFromContext(r.Context())
	run := func(ctx context.Context) error {
		profile, err := s.backupProfile(ctx, target)
		if err != nil {
			return err
		}
		if op == "upload" {
			err = lifecycle.UploadRemoteBackup(ctx, dir, target, req.Name, profile)
		} else {
			err = lifecycle.FetchRemoteBackup(ctx, dir, target, req.Name, profile)
		}
		status := "success"
		if err != nil {
			status = "failed"
		}
		_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, "panel.backup_remote_"+op, target, status, req.Name)
		return err
	}
	if s.opts.Tasks != nil {
		task, err := s.opts.Tasks.Submit(r.Context(), "panel.backup_remote_"+op, "backup", claims.Username, func(ctx context.Context, _ io.Writer, _ func(int)) error { return run(ctx) })
		if err != nil {
			WriteError(w, 500, "TASK_SUBMIT_FAILED", err.Error(), nil)
			return
		}
		WriteJSON(w, 202, map[string]any{"task_id": task.ID})
		return
	}
	if err := run(r.Context()); err != nil {
		WriteError(w, 400, "TRANSFER_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, 200, map[string]bool{"ok": true})
}

func (s *CoreServer) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	cfgSnap := s.settings.CurrentConfig()
	name := r.PathValue("name")
	fullPath, err := lifecycle.ResolveBackupFile(cfgSnap.Paths.DataDir, name)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_BACKUP_NAME", err.Error(), nil)
		return
	}
	f, err := os.Open(fullPath)
	if err != nil {
		WriteError(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "备份文件不存在", nil)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "STAT_FAILED", err.Error(), nil)
		return
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.backup_download", name, "success", "")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *CoreServer) handleUploadBackup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	cfgSnap := s.settings.CurrentConfig()
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	destPath, err := lifecycle.ResolveBackupFile(cfgSnap.Paths.DataDir, name)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_BACKUP_NAME", err.Error(), nil)
		return
	}
	if err := os.MkdirAll(lifecycle.BackupsDir(cfgSnap.Paths.DataDir), 0o700); err != nil {
		WriteError(w, http.StatusInternalServerError, "MKDIR_FAILED", err.Error(), nil)
		return
	}
	tmpPath := destPath + ".upload.tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "OPEN_FAILED", err.Error(), nil)
		return
	}
	written, copyErr := io.Copy(out, http.MaxBytesReader(w, r.Body, 512*1024*1024))
	_ = out.Close()
	if copyErr != nil || written == 0 {
		_ = os.Remove(tmpPath)
		WriteError(w, http.StatusBadRequest, "UPLOAD_FAILED", "上传备份归档失败或文件为空", nil)
		return
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		WriteError(w, http.StatusInternalServerError, "RENAME_FAILED", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.backup_upload", name, "success", fmt.Sprintf("size=%d", written))
	WriteJSON(w, http.StatusCreated, map[string]any{"name": name, "size": written})
}

func (s *CoreServer) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	cfgSnap := s.settings.CurrentConfig()
	name := r.PathValue("name")
	fullPath, err := lifecycle.ResolveBackupFile(cfgSnap.Paths.DataDir, name)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_BACKUP_NAME", err.Error(), nil)
		return
	}
	if err := os.Remove(fullPath); err != nil {
		WriteError(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "备份文件不存在", nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.backup_delete", name, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *CoreServer) handleUpdateBackupSchedule(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Enabled   bool   `json:"enabled"`
		Schedule  string `json:"schedule"`
		KeepCount int    `json:"keep_count"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	req.Schedule = strings.Join(strings.Fields(req.Schedule), " ")
	if req.Schedule == "" {
		req.Schedule = "30 2 * * *"
	}
	if err := cronMod.ValidateSchedule(req.Schedule); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_SCHEDULE", err.Error(), nil)
		return
	}
	if req.KeepCount < 1 {
		req.KeepCount = 7
	}
	if req.KeepCount > 365 {
		req.KeepCount = 365
	}

	ctx := r.Context()
	enVal := "false"
	if req.Enabled {
		enVal = "true"
	}
	_ = s.opts.Store.SetSetting(ctx, "backup_auto_enabled", enVal)
	_ = s.opts.Store.SetSetting(ctx, "backup_auto_schedule", req.Schedule)
	_ = s.opts.Store.SetSetting(ctx, "backup_keep_count", strconv.Itoa(req.KeepCount))

	cfgSnap := s.settings.CurrentConfig()
	if err := cronMod.SyncSystemCron(ctx, s.opts.Platform, s.opts.ConfigPath, &cfgSnap, s.opts.Store); err != nil {
		WriteError(w, http.StatusInternalServerError, "CRON_SYNC_FAILED", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(ctx, claims.Username, claims.ClientIP, "panel.backup_schedule", req.Schedule, "success", fmt.Sprintf("enabled=%v keep=%d", req.Enabled, req.KeepCount))
	WriteJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func (s *CoreServer) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	cfgSnap := s.settings.CurrentConfig()
	archivePath, err := lifecycle.ResolveBackupFile(cfgSnap.Paths.DataDir, req.Name)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_BACKUP_NAME", err.Error(), nil)
		return
	}

	err = s.opts.Store.CloseAndReplace(func() error {
		return lifecycle.RestoreBackup(r.Context(), s.opts.Platform, s.opts.ConfigPath, archivePath, req.Password, false)
	})
	if err != nil {
		if errors.Is(err, lifecycle.ErrBackupPasswordRequired) {
			WriteError(w, http.StatusBadRequest, "BACKUP_PASSWORD_REQUIRED", err.Error(), nil)
			return
		}
		if errors.Is(err, lifecycle.ErrBackupDecryptFailed) {
			WriteError(w, http.StatusBadRequest, "BACKUP_DECRYPT_FAILED", err.Error(), nil)
			return
		}
		WriteError(w, http.StatusBadRequest, "RESTORE_FAILED", err.Error(), nil)
		return
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.restore", req.Name, "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"restored": true})

	// Schedule daemon restart when managed by init system
	if os.Geteuid() == 0 && s.opts.Platform != nil && s.opts.Platform.Service().Name() != "none" {
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = s.opts.Platform.Service().Restart(lifecycle.ServiceName)
		}()
	}
}

func (s *CoreServer) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfgSnap := s.settings.CurrentConfig()
	ch, _ := s.opts.Store.GetSetting(ctx, "update_channel")
	if ch != "beta" {
		ch = "stable"
	}
	mfURL, _ := s.opts.Store.GetSetting(ctx, "update_manifest_url")
	if mfURL == "" {
		mfURL = version.DefaultUpdateManifestURL
	}
	meta, rbReady := lifecycle.ReadRollbackMeta(cfgSnap.Paths.DataDir)
	rbVer := ""
	if rbReady {
		rbVer = meta.PreviousVersion
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"current_version":     version.Short(),
		"channel":             ch,
		"manifest_url":        mfURL,
		"rollback_ready":      rbReady,
		"rollback_version":    rbVer,
		"last_upgrade_status": lifecycle.ReadUpgradeStatus(cfgSnap.Paths.DataDir),
	})
}

func (s *CoreServer) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Channel     string `json:"channel"`
		ManifestURL string `json:"manifest_url"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)

	ch := strings.ToLower(strings.TrimSpace(req.Channel))
	if ch != "beta" && ch != "stable" {
		saved, _ := s.opts.Store.GetSetting(ctx, "update_channel")
		if saved == "beta" {
			ch = "beta"
		} else {
			ch = "stable"
		}
	} else {
		_ = s.opts.Store.SetSetting(ctx, "update_channel", ch)
	}

	mfURL := strings.TrimSpace(req.ManifestURL)
	if mfURL != "" {
		_ = s.opts.Store.SetSetting(ctx, "update_manifest_url", mfURL)
	} else {
		mfURL, _ = s.opts.Store.GetSetting(ctx, "update_manifest_url")
	}

	cfgSnap := s.settings.CurrentConfig()
	res, err := lifecycle.CheckForUpdate(ctx, mfURL, ch, cfgSnap.Paths.DataDir, nil)
	if err != nil {
		WriteError(w, http.StatusBadGateway, "UPDATE_CHECK_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusOK, res)
}

func (s *CoreServer) handleApplyUpdate(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		TargetVersion string `json:"target_version"`
		DownloadURL   string `json:"download_url"`
		SHA256        string `json:"sha256"`
		Minisig       string `json:"minisig"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	if strings.TrimSpace(req.DownloadURL) == "" || strings.TrimSpace(req.SHA256) == "" {
		WriteError(w, http.StatusBadRequest, "MISSING_UPDATE_SPEC", "更新参数不完整（必须包含 HTTPS 下载地址与 SHA-256 校验值）", nil)
		return
	}

	spec := lifecycle.UpgradeSpec{
		ConfigPath:     s.opts.ConfigPath,
		TargetVersion:  strings.TrimSpace(req.TargetVersion),
		DownloadURL:    strings.TrimSpace(req.DownloadURL),
		ExpectedSHA256: strings.TrimSpace(req.SHA256),
		Minisig:        strings.TrimSpace(req.Minisig),
		Actor:          claims.Username,
	}
	if err := lifecycle.SpawnDetachedUpgrade(s.opts.Platform, spec); err != nil {
		WriteError(w, http.StatusInternalServerError, "UPGRADE_SPAWN_FAILED", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.upgrade_trigger", spec.TargetVersion, "success", "")
	WriteJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

func (s *CoreServer) handleRollbackVersion(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var meta *lifecycle.RollbackMetadata
	err := s.opts.Store.CloseAndReplace(func() error {
		var rbErr error
		meta, rbErr = lifecycle.RollbackPreviousVersion(r.Context(), s.opts.Platform, s.opts.ConfigPath, claims.Username, lifecycle.UpgradeHooks{
			RestartService: func() error { return nil },
		})
		return rbErr
	})
	if err != nil {
		if errors.Is(err, lifecycle.ErrNoRollbackSnapshot) {
			WriteError(w, http.StatusBadRequest, "NO_ROLLBACK_SNAPSHOT", err.Error(), nil)
			return
		}
		WriteError(w, http.StatusBadRequest, "ROLLBACK_FAILED", err.Error(), nil)
		return
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"rolled_back":      true,
		"previous_version": meta.PreviousVersion,
	})

	if os.Geteuid() == 0 && s.opts.Platform != nil && s.opts.Platform.Service().Name() != "none" {
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = s.opts.Platform.Service().Restart(lifecycle.ServiceName)
		}()
	}
}

func (s *CoreServer) handleUninstallPanel(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var req struct {
		Purge             bool   `json:"purge"`
		CronMode          string `json:"cron_mode"` // "comment" | "delete"
		RemoveSites       bool   `json:"remove_sites"`
		RemoveWebRuntimes bool   `json:"remove_web_runtimes"`
		RemoveApps        bool   `json:"remove_apps"`
		PurgeAppData      bool   `json:"purge_app_data"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)

	mode := lifecycle.CronCommentOut
	if strings.EqualFold(strings.TrimSpace(req.CronMode), "delete") {
		mode = lifecycle.CronDelete
	}
	if !req.RemoveApps {
		req.PurgeAppData = false
	}

	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "panel.uninstall", "panel", "success",
		fmt.Sprintf("purge=%v cron_mode=%s remove_sites=%v remove_web_runtimes=%v remove_apps=%v purge_app_data=%v",
			req.Purge, mode, req.RemoveSites, req.RemoveWebRuntimes, req.RemoveApps, req.PurgeAppData))

	uOpts := lifecycle.UninstallOptions{
		ConfigPath:        s.opts.ConfigPath,
		Purge:             req.Purge,
		CronMode:          mode,
		RemoveSites:       req.RemoveSites,
		RemoveWebRuntimes: req.RemoveWebRuntimes,
		RemoveApps:        req.RemoveApps,
		PurgeAppData:      req.PurgeAppData,
	}

	if os.Geteuid() == 0 {
		if err := lifecycle.SpawnDetachedUninstall(s.opts.Platform, uOpts); err != nil {
			WriteError(w, http.StatusInternalServerError, "UNINSTALL_SPAWN_FAILED", "启动独立卸载进程失败: "+err.Error(), nil)
			return
		}
		WriteJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
		return
	}

	// Non-root dev/test mode: run cleanup synchronously for deterministic testing
	if err := lifecycle.UninstallPanel(r.Context(), s.opts.Platform, uOpts); err != nil {
		WriteError(w, http.StatusInternalServerError, "UNINSTALL_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
}
