package website

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/caddy"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/nginx"
)

type ExternalWebCandidateView struct {
	Name            string   `json:"name"`
	Domains         []string `json:"domains"`
	SiteType        string   `json:"site_type"`
	RootDir         string   `json:"root_dir"`
	IndexFiles      string   `json:"index_files"`
	ProxyUpstream   string   `json:"proxy_upstream"`
	SSLCertPath     string   `json:"ssl_cert_path"`
	SSLKeyPath      string   `json:"ssl_key_path"`
	ForceHTTPS      bool     `json:"force_https"`
	RawConfig       string   `json:"raw_config"`
	ConflictDomains []string `json:"conflict_domains,omitempty"`
}

type ExternalWebFileView struct {
	Engine       string                     `json:"engine"` // "nginx" | "caddy"
	Format       string                     `json:"format"` // "nginx" | "caddyfile" | "json"
	Path         string                     `json:"path"`
	RealPath     string                     `json:"real_path"`
	IsSymlink    bool                       `json:"is_symlink"`
	IsMainConfig bool                       `json:"is_main_config"`
	Size         int64                      `json:"size"`
	ModTime      string                     `json:"mod_time"`
	Servers      any                        `json:"servers"`
	Candidates   []ExternalWebCandidateView `json:"candidates"`
	Adoptable    bool                       `json:"adoptable"`
	AdoptNote    string                     `json:"adopt_note,omitempty"`
}

type (
	ExternalNginxCandidateView = ExternalWebCandidateView
	ExternalNginxFileView      = ExternalWebFileView
)

type AdoptResult struct {
	Engine            string   `json:"engine"`
	AdoptedSitesCount int      `json:"adopted_sites_count"`
	ImportedCerts     int      `json:"imported_certs"`
	BackupFiles       []string `json:"backup_files"`
	Warnings          []string `json:"warnings,omitempty"`
}

// ListExternalNginxConfigs preserves compatibility with callers querying Nginx specifically.
func (m *Module) ListExternalNginxConfigs(ctx context.Context) ([]ExternalWebFileView, error) {
	return m.ListExternalWebConfigs(ctx, "nginx")
}

func (m *Module) ListExternalCaddyConfigs(ctx context.Context) ([]ExternalWebFileView, error) {
	return m.ListExternalWebConfigs(ctx, "caddy")
}

func (m *Module) ListExternalWebConfigs(ctx context.Context, engine string) ([]ExternalWebFileView, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	existingSites, _ := m.store.ListSites(ctx)
	takenDomains := make(map[string]bool)
	for _, s := range existingSites {
		for _, d := range s.Domains {
			takenDomains[strings.ToLower(d)] = true
		}
	}

	switch engine {
	case "nginx":
		files, err := m.ngEngine.DiscoverExternalConfigs()
		if err != nil {
			return nil, err
		}
		out := make([]ExternalWebFileView, 0, len(files))
		for _, f := range files {
			cViews := make([]ExternalWebCandidateView, 0, len(f.Candidates))
			hasConflict := false
			for _, c := range f.Candidates {
				var conflicts []string
				for _, d := range c.Domains {
					if takenDomains[strings.ToLower(d)] {
						conflicts = append(conflicts, d)
					}
				}
				if len(conflicts) > 0 {
					hasConflict = true
				}
				cViews = append(cViews, ExternalWebCandidateView{
					Name:            c.Name,
					Domains:         c.Domains,
					SiteType:        c.SiteType,
					RootDir:         c.RootDir,
					IndexFiles:      c.IndexFiles,
					ProxyUpstream:   c.ProxyUpstream,
					SSLCertPath:     c.SSLCertPath,
					SSLKeyPath:      c.SSLKeyPath,
					ForceHTTPS:      c.ForceHTTPS,
					RawConfig:       c.RawConfig,
					ConflictDomains: conflicts,
				})
			}
			adoptable := f.Adoptable && !hasConflict
			note := f.AdoptNote
			if hasConflict {
				adoptable = false
				note = "包含已在面板网站列表中存在的同名域名（支持原位编辑）"
			}
			if f.Servers == nil {
				f.Servers = []nginx.ExternalServerBlock{}
			}
			out = append(out, ExternalWebFileView{
				Engine:       "nginx",
				Format:       "nginx",
				Path:         f.Path,
				RealPath:     f.RealPath,
				IsSymlink:    f.IsSymlink,
				IsMainConfig: f.IsMainConfig,
				Size:         f.Size,
				ModTime:      f.ModTime.UTC().Format("2006-01-02T15:04:05Z"),
				Servers:      f.Servers,
				Candidates:   cViews,
				Adoptable:    adoptable,
				AdoptNote:    note,
			})
		}
		return out, nil

	case "caddy":
		files, err := m.cdEngine.DiscoverExternalConfigs()
		if err != nil {
			return nil, err
		}
		out := make([]ExternalWebFileView, 0, len(files))
		for _, f := range files {
			cViews := make([]ExternalWebCandidateView, 0, len(f.Candidates))
			hasConflict := false
			for _, c := range f.Candidates {
				var conflicts []string
				for _, d := range c.Domains {
					if takenDomains[strings.ToLower(d)] {
						conflicts = append(conflicts, d)
					}
				}
				if len(conflicts) > 0 {
					hasConflict = true
				}
				cViews = append(cViews, ExternalWebCandidateView{
					Name:            c.Name,
					Domains:         c.Domains,
					SiteType:        c.SiteType,
					RootDir:         c.RootDir,
					IndexFiles:      c.IndexFiles,
					ProxyUpstream:   c.ProxyUpstream,
					SSLCertPath:     c.SSLCertPath,
					SSLKeyPath:      c.SSLKeyPath,
					ForceHTTPS:      c.ForceHTTPS,
					RawConfig:       c.RawConfig,
					ConflictDomains: conflicts,
				})
			}
			adoptable := f.Adoptable && !hasConflict
			note := f.AdoptNote
			if hasConflict {
				adoptable = false
				note = "包含已在面板网站列表中存在的同名域名（支持原位编辑）"
			}
			if f.Servers == nil {
				f.Servers = []caddy.ExternalSiteBlock{}
			}
			out = append(out, ExternalWebFileView{
				Engine:       "caddy",
				Format:       f.Format,
				Path:         f.Path,
				RealPath:     f.RealPath,
				IsSymlink:    f.IsSymlink,
				IsMainConfig: f.IsMainConfig,
				Size:         f.Size,
				ModTime:      f.ModTime.UTC().Format("2006-01-02T15:04:05Z"),
				Servers:      f.Servers,
				Candidates:   cViews,
				Adoptable:    adoptable,
				AdoptNote:    note,
			})
		}
		return out, nil

	default:
		return nil, fmt.Errorf("仅支持扫描 nginx 或 caddy 外部配置")
	}
}

func (m *Module) handleListExternalWebConfigs(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.PathValue("engine")))
	items, err := m.ListExternalWebConfigs(r.Context(), eng)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "SCAN_FAILED", err.Error())
		return
	}
	adoptableCount := 0
	for _, it := range items {
		if it.Adoptable {
			adoptableCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":          eng,
		"items":           items,
		"adoptable_count": adoptableCount,
	})
}

func (m *Module) handleReadExternalWebFile(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.PathValue("engine")))
	targetPath := strings.TrimSpace(r.URL.Query().Get("path"))

	switch eng {
	case "nginx":
		cleanPath, realPath, isSym, content, err := m.ngEngine.ReadExternalConfigFile(targetPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "READ_EXTERNAL_CONF_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"engine":     "nginx",
			"path":       cleanPath,
			"real_path":  realPath,
			"is_symlink": isSym,
			"content":    content,
			"servers":    nginx.ParseServerBlocks(content),
		})
	case "caddy":
		cleanPath, realPath, isSym, content, err := m.cdEngine.ReadExternalConfigFile(targetPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "READ_EXTERNAL_CONF_FAILED", err.Error())
			return
		}
		var servers any
		if strings.HasSuffix(strings.ToLower(cleanPath), ".json") {
			servers, _ = caddy.ParseCaddyJSONConfig(content)
		} else {
			servers = caddy.ParseCaddyfileBlocks(content)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"engine":     "caddy",
			"path":       cleanPath,
			"real_path":  realPath,
			"is_symlink": isSym,
			"content":    content,
			"servers":    servers,
		})
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "仅支持 nginx 或 caddy")
	}
}

func (m *Module) handleSaveExternalWebFile(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.PathValue("engine")))
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}

	switch eng {
	case "nginx":
		if err := m.ngEngine.SaveExternalConfigFile(req.Path, req.Content); err != nil {
			writeErr(w, http.StatusBadRequest, "NGINX_VALIDATE_FAILED", err.Error())
			return
		}
		m.audit(r, "webserver.nginx_external_edit", req.Path, "success", "")
		writeJSON(w, http.StatusOK, map[string]any{
			"saved":   true,
			"servers": nginx.ParseServerBlocks(req.Content),
		})
	case "caddy":
		if err := m.cdEngine.SaveExternalConfigFile(req.Path, req.Content); err != nil {
			writeErr(w, http.StatusBadRequest, "CADDY_VALIDATE_FAILED", err.Error())
			return
		}
		m.audit(r, "webserver.caddy_external_edit", req.Path, "success", "")
		writeJSON(w, http.StatusOK, map[string]any{"saved": true})
	default:
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "仅支持 nginx 或 caddy")
	}
}

func (m *Module) handleAdoptExternalWebFiles(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.PathValue("engine")))
	var req struct {
		Paths       []string `json:"paths"`
		PreserveRaw *bool    `json:"preserve_raw"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	if len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, "EMPTY_PATHS", "请至少选择一个要纳管的配置文件")
		return
	}
	preserveRaw := true
	if req.PreserveRaw != nil {
		preserveRaw = *req.PreserveRaw
	}

	res, err := m.AdoptExternalWebFiles(r.Context(), eng, req.Paths, preserveRaw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ADOPT_FAILED", err.Error())
		return
	}
	m.audit(r, "webserver."+eng+"_adopt", strings.Join(req.Paths, ","), "success", fmt.Sprintf("sites=%d", res.AdoptedSitesCount))
	writeJSON(w, http.StatusOK, res)
}

func (m *Module) AdoptExternalNginxFiles(ctx context.Context, paths []string, preserveRaw bool) (*AdoptResult, error) {
	return m.AdoptExternalWebFiles(ctx, "nginx", paths, preserveRaw)
}

func (m *Module) AdoptExternalCaddyFiles(ctx context.Context, paths []string, preserveRaw bool) (*AdoptResult, error) {
	return m.AdoptExternalWebFiles(ctx, "caddy", paths, preserveRaw)
}

// AdoptExternalWebFiles atomically imports selected external Nginx or Caddy config files into ZeroPanel's `sites` & `certificates` tables,
// archives original files to `.bak`, validates & reloads the engine, and rolls back completely on failure.
func (m *Module) AdoptExternalWebFiles(ctx context.Context, engine string, paths []string, preserveRaw bool) (*AdoptResult, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if engine != "nginx" && engine != "caddy" {
		return nil, fmt.Errorf("仅支持纳管 nginx 或 caddy 外部配置")
	}

	existingSites, err := m.store.ListSites(ctx)
	if err != nil {
		return nil, err
	}

	activeEng, _ := m.store.GetActiveWebServer(ctx)
	if activeEng == "" {
		activeEng = engine
		_ = m.store.SetActiveWebServer(ctx, engine)
	} else if activeEng != engine {
		// Allow seamless auto-switch when panel currently has 0 sites or when the other engine isn't installed
		otherInstalled := m.detectEngineStatus(ctx, activeEng).Installed
		if len(existingSites) == 0 || !otherInstalled {
			activeEng = engine
			_ = m.store.SetActiveWebServer(ctx, engine)
		} else {
			return nil, fmt.Errorf("当前启用引擎为 %s，请先将当前引擎切换为 %s 后再纳管其本机配置文件", strings.ToUpper(activeEng), strings.ToUpper(engine))
		}
	}

	takenDomains := make(map[string]string)
	for _, s := range existingSites {
		for _, d := range s.Domains {
			takenDomains[strings.ToLower(d)] = s.Name
		}
	}

	type unifiedCandidate struct {
		Name          string
		Domains       []string
		SiteType      string
		RootDir       string
		IndexFiles    string
		ProxyUpstream string
		SSLCertPath   string
		SSLKeyPath    string
		ForceHTTPS    bool
		RawConfig     string
	}
	type filePlan struct {
		cleanPath  string
		candidates []unifiedCandidate
	}

	var plans []filePlan
	seenPath := make(map[string]bool)

	// Re-discover via engine so Caddy Auto-HTTPS certs & `caddy adapt` routes are populated identically
	discoveredViews, err := m.ListExternalWebConfigs(ctx, engine)
	if err != nil {
		return nil, err
	}
	viewByPath := make(map[string]ExternalWebFileView, len(discoveredViews))
	for _, v := range discoveredViews {
		viewByPath[v.Path] = v
	}

	for _, rawP := range paths {
		var cleanP string
		if engine == "nginx" {
			var vErr error
			cleanP, _, _, vErr = m.ngEngine.IsAllowedExternalConfPath(rawP)
			if vErr != nil {
				return nil, vErr
			}
		} else {
			var vErr error
			cleanP, _, _, vErr = m.cdEngine.IsAllowedExternalConfPath(rawP)
			if vErr != nil {
				return nil, vErr
			}
		}
		if seenPath[cleanP] {
			continue
		}
		seenPath[cleanP] = true

		fv, found := viewByPath[cleanP]
		if !found || len(fv.Candidates) == 0 {
			return nil, fmt.Errorf("配置文件 %s 未识别到可纳管的有效域名站点块", cleanP)
		}

		var cands []unifiedCandidate
		for _, c := range fv.Candidates {
			for _, d := range c.Domains {
				if owner, exists := takenDomains[strings.ToLower(d)]; exists {
					return nil, fmt.Errorf("域名 %s 已存在于站点 %q 中，无法重复纳管 (%s)", d, owner, cleanP)
				}
				takenDomains[strings.ToLower(d)] = c.Name
			}
			cands = append(cands, unifiedCandidate{
				Name:          c.Name,
				Domains:       c.Domains,
				SiteType:      c.SiteType,
				RootDir:       c.RootDir,
				IndexFiles:    c.IndexFiles,
				ProxyUpstream: c.ProxyUpstream,
				SSLCertPath:   c.SSLCertPath,
				SSLKeyPath:    c.SSLKeyPath,
				ForceHTTPS:    c.ForceHTTPS,
				RawConfig:     c.RawConfig,
			})
		}
		plans = append(plans, filePlan{cleanPath: cleanP, candidates: cands})
	}

	var (
		createdSiteIDs []int64
		createdCertIDs []int64
		restores       []func()
		backupPaths    []string
		warnings       []string
	)

	rollbackAll := func() {
		for i := len(restores) - 1; i >= 0; i-- {
			restores[i]()
		}
		for _, sid := range createdSiteIDs {
			_ = m.store.DeleteSite(ctx, sid)
		}
		for _, cid := range createdCertIDs {
			_ = m.store.DeleteCertificate(ctx, cid)
		}
		_ = m.ReapplyActiveConfig(ctx)
	}

	for _, plan := range plans {
		for _, cand := range plan.candidates {
			var certID int64
			if cand.SSLCertPath != "" && cand.SSLKeyPath != "" {
				cid, newlyCreated := m.registerExternalCertIfPresent(ctx, cand.SSLCertPath, cand.SSLKeyPath, cand.Domains)
				if cid > 0 {
					certID = cid
					if newlyCreated {
						createdCertIDs = append(createdCertIDs, cid)
					}
				}
			} else if engine == "caddy" && cand.ForceHTTPS {
				warnings = append(warnings, fmt.Sprintf("站点 %q 原依赖 Caddy 自动 HTTPS 且本地尚未找到已签发证书文件，纳管后可在【SSL 证书】页签一键签发 ACME 证书", cand.Name))
			}

			useRaw := preserveRaw
			siteType := cand.SiteType
			proxyUp := cand.ProxyUpstream
			var phpVer string

			if !useRaw {
				if siteType == "php" {
					if rts, rtErr := m.store.ListPHPRuntimes(ctx); rtErr == nil {
						for _, rt := range rts {
							if rt.Installed {
								phpVer = rt.Version
								break
							}
						}
					}
					if phpVer == "" {
						useRaw = true
						warnings = append(warnings, fmt.Sprintf("站点 %q 使用外部 PHP-FPM Socket，已自动保留原完整路由配置以确保服务不中断", cand.Name))
					}
				} else if siteType == "proxy" {
					u, uErr := url.Parse(proxyUp)
					if uErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.Contains(u.Host, "_") {
						useRaw = true
						warnings = append(warnings, fmt.Sprintf("站点 %q 使用特殊上游标识，已自动保留原完整配置", cand.Name))
					}
				} else if siteType == "static" && strings.TrimSpace(cand.RootDir) == "" {
					useRaw = true
				}
			}

			indexFiles := cand.IndexFiles
			if indexFiles == "" {
				indexFiles = "index.html index.htm"
			}
			rawWebCfg := ""
			if useRaw {
				rawWebCfg = cand.RawConfig
			}

			created, cErr := m.store.CreateSite(ctx, &store.Site{
				Name:          cand.Name,
				Domains:       cand.Domains,
				SiteType:      siteType,
				RootDir:       cand.RootDir,
				ProxyUpstream: proxyUp,
				PHPVersion:    phpVer,
				CertID:        certID,
				ForceHTTPS:    cand.ForceHTTPS && certID > 0,
				HTTP2Enabled:  true,
				GzipEnabled:   true,
				IndexFiles:    indexFiles,
				RawWebConfig:  rawWebCfg,
				Enabled:       true,
			})
			if cErr != nil {
				rollbackAll()
				return nil, fmt.Errorf("写入纳管站点 %q 失败: %w", cand.Name, cErr)
			}
			createdSiteIDs = append(createdSiteIDs, created.ID)
		}

		var (
			bakPath   string
			restoreFn func()
			aErr      error
		)
		if engine == "nginx" {
			bakPath, restoreFn, aErr = m.ngEngine.ArchiveExternalConfigForAdopt(plan.cleanPath)
		} else {
			bakPath, restoreFn, aErr = m.cdEngine.ArchiveExternalConfigForAdopt(plan.cleanPath)
		}
		if aErr != nil {
			rollbackAll()
			return nil, aErr
		}
		restores = append(restores, restoreFn)
		backupPaths = append(backupPaths, bakPath)
	}

	if err := m.ReapplyActiveConfig(ctx); err != nil {
		rollbackAll()
		return nil, fmt.Errorf("纳管后 %s 校验或重载未通过，已自动无损还原原配置文件: %w", strings.ToUpper(engine), err)
	}

	return &AdoptResult{
		Engine:            engine,
		AdoptedSitesCount: len(createdSiteIDs),
		ImportedCerts:     len(createdCertIDs),
		BackupFiles:       backupPaths,
		Warnings:          warnings,
	}, nil
}

func (m *Module) registerExternalCertIfPresent(ctx context.Context, certPath, keyPath string, fallbackDomains []string) (certID int64, newlyCreated bool) {
	existing, err := m.store.ListCertificates(ctx)
	if err == nil {
		for _, c := range existing {
			if c.CertPath == certPath {
				return c.ID, false
			}
		}
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return 0, false
	}
	if _, kErr := os.Stat(keyPath); kErr != nil {
		return 0, false
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, false
	}

	var doms []string
	seen := make(map[string]bool)
	for _, d := range leaf.DNSNames {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			doms = append(doms, d)
		}
	}
	if len(doms) == 0 && leaf.Subject.CommonName != "" {
		doms = []string{strings.ToLower(leaf.Subject.CommonName)}
	}
	if len(doms) == 0 {
		doms = fallbackDomains
	}

	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if issuer == "" {
		issuer = "External PEM"
	}

	name := doms[0] + " (本机导入)"
	created, err := m.store.CreateCertificate(ctx, &store.Certificate{
		Name:          name,
		Domains:       doms,
		Source:        "custom",
		ChallengeType: "none",
		CertPath:      certPath,
		KeyPath:       keyPath,
		Issuer:        issuer,
		NotBefore:     leaf.NotBefore,
		NotAfter:      leaf.NotAfter,
		AutoRenew:     false,
	})
	if err != nil {
		return 0, false
	}
	return created.ID, true
}
