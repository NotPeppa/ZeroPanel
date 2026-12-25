package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
)

func (s *CoreServer) externalEntryAndOrigin(r *http.Request) (entry string, origin string) {
	cfgSnap := s.settings.CurrentConfig()
	entry = strings.TrimSpace(r.Header.Get("X-ZP-Entry"))
	if entry == "" {
		entry = cfgSnap.Server.Entry
	}
	if entry == "/" {
		entry = ""
	}

	proto := strings.TrimSpace(r.Header.Get("X-ZP-Proto"))
	if proto == "" {
		if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || cfgSnap.Server.TLSMode != "off" {
			proto = "https"
		} else {
			proto = "http"
		}
	}

	host := strings.TrimSpace(r.Host)
	if host == "" || host == "core" {
		host = fmt.Sprintf("127.0.0.1:%d", cfgSnap.Server.Port)
	}
	origin = fmt.Sprintf("%s://%s", proto, host)
	return entry, origin
}

func (s *CoreServer) defaultOIDCCallbackURL(r *http.Request) string {
	entry, origin := s.externalEntryAndOrigin(r)
	return origin + entry + "/api/v1/auth/oidc/callback"
}

func (s *CoreServer) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	prov := s.oidc.PublicProviders(r.Context())
	prov.PanelName = s.currentPanelName(r.Context())
	prov.PanelLogo = s.currentPanelLogo(r.Context())
	WriteJSON(w, http.StatusOK, prov)
}

func (s *CoreServer) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromHeader(r)
	entry, _ := s.externalEntryAndOrigin(r)
	if !s.checkIPAllowed(r.Context(), clientIP, r.Header.Get("X-ZP-Has-Proxy-Headers") == "1") {
		s.redirectOIDCLoginError(w, r, entry, "当前 IP 不在面板访问白名单内")
		return
	}

	purpose := strings.TrimSpace(r.URL.Query().Get("purpose"))
	var boundSessionID string
	if purpose == "reverify" {
		// SameSite=Strict session cookies are sent on this first-party start request,
		// but browsers omit them on the cross-site redirect back from the external IdP.
		// Bind the verified session ID into the single-use server-side OIDC flow state here.
		if sessCookie, cErr := r.Cookie(auth.SessionCookieName); cErr == nil && sessCookie.Value != "" {
			if sess, sErr := s.opts.Store.GetSessionByTokenHash(r.Context(), security.SHA256Hex(sessCookie.Value)); sErr == nil {
				boundSessionID = sess.ID
			}
		}
	}
	authURL, state, err := s.oidc.BeginFlowForSession(r.Context(), s.defaultOIDCCallbackURL(r), purpose, boundSessionID, time.Now())
	if err != nil {
		s.redirectOIDCLoginError(w, r, entry, err.Error())
		return
	}

	cfgSnap := s.settings.CurrentConfig()
	http.SetCookie(w, &http.Cookie{
		Name:     auth.OIDCStateCookieName,
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   cfgSnap.Server.TLSMode != "off",
		SameSite: http.SameSiteLaxMode, // Lax allows top-level GET return from external IdP while blocking CSRF POST
		MaxAge:   300,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *CoreServer) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromHeader(r)
	entry, _ := s.externalEntryAndOrigin(r)
	cfgSnap := s.settings.CurrentConfig()

	// Always clear the one-shot OIDC state cookie
	var cookieState string
	if c, err := r.Cookie(auth.OIDCStateCookieName); err == nil {
		cookieState = c.Value
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.OIDCStateCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   cfgSnap.Server.TLSMode != "off",
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	if !s.checkIPAllowed(r.Context(), clientIP, r.Header.Get("X-ZP-Has-Proxy-Headers") == "1") {
		s.redirectOIDCLoginError(w, r, entry, "当前 IP 不在面板访问白名单内")
		return
	}

	if idpErr := strings.TrimSpace(r.URL.Query().Get("error")); idpErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		msg := "OIDC 授权未完成: " + idpErr
		if desc != "" {
			msg += " (" + desc + ")"
		}
		_ = s.opts.Store.WriteAudit(r.Context(), "oidc", clientIP, "auth.oidc_login", "panel", "failed", idpErr)
		s.redirectOIDCLoginError(w, r, entry, msg)
		return
	}

	now := time.Now()
	identity, err := s.oidc.CompleteFlow(
		r.Context(),
		cookieState,
		r.URL.Query().Get("state"),
		r.URL.Query().Get("code"),
		now,
	)
	if err != nil {
		_ = s.opts.Store.WriteAudit(r.Context(), "oidc", clientIP, "auth.oidc_login", "panel", "failed", err.Error())
		s.redirectOIDCLoginError(w, r, entry, err.Error())
		return
	}

	// Step-up secondary verification mode (`purpose=reverify` opened from ReverifyModal popup)
	if identity.Purpose == "reverify" {
		targetSessID := strings.TrimSpace(identity.SessionID)
		targetUsername := "admin"
		if targetSessID != "" {
			if sess, sErr := s.opts.Store.GetSessionByID(r.Context(), targetSessID); sErr == nil && sess != nil {
				targetUsername = sess.Username
			} else {
				targetSessID = ""
			}
		}
		if targetSessID == "" {
			if sessCookie, cErr := r.Cookie(auth.SessionCookieName); cErr == nil && sessCookie.Value != "" {
				if sess, sErr := s.opts.Store.GetSessionByTokenHash(r.Context(), security.SHA256Hex(sessCookie.Value)); sErr == nil {
					targetSessID = sess.ID
					targetUsername = sess.Username
				}
			}
		}
		if targetSessID != "" {
			_ = s.opts.Store.UpdateSessionReverified(r.Context(), targetSessID, now)
			_ = s.opts.Store.WriteAudit(r.Context(), targetUsername, clientIP, "auth.reverify", "panel", "success", "oidc:"+identity.DisplayLabel())
			writeFirstPartyReverifyHTML(w)
			return
		}
	}

	adminUser, err := s.opts.Store.GetPrimaryAdmin(r.Context())
	if err != nil {
		s.redirectOIDCLoginError(w, r, entry, "未找到面板主管理员账户")
		return
	}

	res, err := s.opts.Auth.IssueSessionForUser(r.Context(), adminUser, clientIP, r.UserAgent(), now)
	if err != nil {
		s.redirectOIDCLoginError(w, r, entry, "创建面板会话失败")
		return
	}

	actorLabel := fmt.Sprintf("%s(oidc:%s)", adminUser.Username, identity.DisplayLabel())
	_ = s.opts.Store.WriteAudit(r.Context(), actorLabel, clientIP, "auth.oidc_login", "panel", "success", "sub="+identity.Subject)

	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    res.RawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   cfgSnap.Server.TLSMode != "off",
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.SessionMaxLifetime.Seconds()),
	})

	if s.notify != nil {
		pol := s.notify.LoadPolicy(r.Context())
		if pol.LoginSuccessEnabled {
			go func(user, oidcLabel, ip, ua string) {
				_, _ = s.notify.Emit(context.Background(), notify.Message{
					EventKey: "security.login_ok." + ip,
					Category: "security",
					Severity: "info",
					Title:    fmt.Sprintf("管理员通过 OIDC 登录面板 (%s)", oidcLabel),
					Body:     fmt.Sprintf("管理员账号 %s 已通过 OIDC (%s) 从 IP %s 登录面板。\nUser-Agent: %s", user, oidcLabel, ip, ua),
				}, false)
			}(adminUser.Username, identity.DisplayLabel(), clientIP, r.UserAgent())
		}
	}

	// Emit a 200 OK first-party HTML bounce rather than a cross-site 302 chain so SameSite=Strict
	// session cookies are sent immediately on Safari, Chrome, Firefox, and Edge.
	writeFirstPartyBounceHTML(w, entry+"/")
}

func (s *CoreServer) redirectOIDCLoginError(w http.ResponseWriter, r *http.Request, entry, errMsg string) {
	loginPath := entry + "/login?noredirect=1&oidc_error=" + url.QueryEscape(errMsg)
	http.Redirect(w, r, loginPath, http.StatusFound)
}

func writeFirstPartyBounceHTML(w http.ResponseWriter, targetPath string) {
	if targetPath == "" {
		targetPath = "/"
	}
	escapedAttr := html.EscapeString(targetPath)
	jsTargetBytes, _ := json.Marshal(targetPath)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Signing in...</title></head><body><script>window.location.replace(%s);</script></body></html>`, escapedAttr, string(jsTargetBytes))
}

func writeFirstPartyReverifyHTML(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>身份验证已通过</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0f172a;color:#e2e8f0}
  @media(prefers-color-scheme:light){body{background:#f8fafc;color:#0f172a}}
  .card{padding:28px 32px;border-radius:14px;text-align:center;max-width:360px;background:rgba(148,163,184,.12);border:1px solid rgba(148,163,184,.25)}
  h3{margin:0 0 8px;font-size:16px}
  p{margin:0 0 16px;font-size:13px;opacity:.8;line-height:1.5}
  button{padding:8px 18px;border-radius:8px;border:none;background:#10b981;color:#fff;font-size:13px;cursor:pointer}
</style>
</head>
<body>
<div class="card">
  <h3>身份二次验证已通过</h3>
  <p>正在自动返回原页面并继续操作…<br>若此窗口未自动关闭，可直接点击下方按钮关闭。</p>
  <button type="button" onclick="window.close()">关闭窗口</button>
</div>
<script>
(function(){
  var ts = String(Date.now());
  try {
    if (typeof BroadcastChannel !== "undefined") {
      var bc = new BroadcastChannel("zp-oidc-reverify");
      bc.postMessage({ type: "zp:oidc-reverified", ts: ts });
      bc.close();
    }
  } catch (e) {}
  try {
    window.localStorage.setItem("zp_oidc_reverified_ts", ts);
  } catch (e) {}
  try {
    if (window.opener && !window.opener.closed) {
      window.opener.postMessage({ type: "zp:oidc-reverified", ts: ts }, window.location.origin);
    }
  } catch (e) {}
  try { window.close(); } catch (e) {}
  setTimeout(function(){ try { window.close(); } catch (e) {} }, 150);
})();
</script>
</body>
</html>`)
}

func (s *CoreServer) handleGetOIDCConfig(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"config":               s.oidc.AdminView(r.Context()),
		"default_callback_url": s.defaultOIDCCallbackURL(r),
	})
}

func (s *CoreServer) handleSaveOIDCConfig(w http.ResponseWriter, r *http.Request) {
	claims, _ := ClaimsFromContext(r.Context())
	var in auth.OIDCConfigInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&in); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	view, err := s.oidc.SaveConfig(r.Context(), in)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_OIDC_CONFIG", err.Error(), nil)
		return
	}
	detail := fmt.Sprintf("enabled=%v disable_pwd=%v issuer=%s", view.Enabled, view.DisablePasswordLogin, view.IssuerURL)
	_ = s.opts.Store.WriteAudit(r.Context(), claims.Username, claims.ClientIP, "security.oidc_config", "panel", "success", detail)
	WriteJSON(w, http.StatusOK, map[string]any{
		"config":               view,
		"default_callback_url": s.defaultOIDCCallbackURL(r),
	})
}

func (s *CoreServer) handleTestOIDCConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IssuerURL          string `json:"issuer_url"`
		InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效", nil)
		return
	}
	res, err := s.oidc.TestDiscovery(r.Context(), req.IssuerURL, req.InsecureSkipVerify)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "OIDC_DISCOVERY_FAILED", err.Error(), nil)
		return
	}
	WriteJSON(w, http.StatusOK, res)
}

func (s *CoreServer) handleCLIOIDCOff(w http.ResponseWriter, r *http.Request) {
	if err := auth.DisableOIDCInStore(r.Context(), s.opts.Store); err != nil {
		WriteError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
		return
	}
	_ = s.opts.Store.WriteAudit(r.Context(), "root(cli)", "127.0.0.1", "security.disable_oidc", "panel", "success", "")
	WriteJSON(w, http.StatusOK, map[string]any{"disabled": true})
}
