package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

const (
	SettingKeyOIDC       = "oidc_config"
	OIDCStateCookieName  = "zp_oidc_state"
	oidcFlowTTL          = 5 * time.Minute
	maxPendingOIDCFlows  = 256
	oidcClockSkewLeeway  = 60 * time.Second
)

// OIDCConfig is persisted as JSON in settings[oidc_config] with ClientSecretCipher sealed via SealBox.
type OIDCConfig struct {
	Enabled              bool   `json:"enabled"`
	ProviderName         string `json:"provider_name"`
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	ClientSecretCipher   string `json:"client_secret_cipher,omitempty"`
	Scopes               string `json:"scopes"`
	AllowedUsers         string `json:"allowed_users"`  // Comma/newline separated email, preferred_username, or sub
	AllowedGroups        string `json:"allowed_groups"` // Comma/newline separated group/role names
	RedirectURL          string `json:"redirect_url"`   // Optional custom callback URL override
	AutoRedirect         bool   `json:"auto_redirect"`
	DisablePasswordLogin bool   `json:"disable_password_login"`
	InsecureSkipVerify   bool   `json:"insecure_skip_verify"`
}

// OIDCAdminView is returned to authenticated admins in Settings (never exposes plaintext ClientSecret).
type OIDCAdminView struct {
	Enabled              bool   `json:"enabled"`
	ProviderName         string `json:"provider_name"`
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	HasClientSecret      bool   `json:"has_client_secret"`
	Scopes               string `json:"scopes"`
	AllowedUsers         string `json:"allowed_users"`
	AllowedGroups        string `json:"allowed_groups"`
	RedirectURL          string `json:"redirect_url"`
	AutoRedirect         bool   `json:"auto_redirect"`
	DisablePasswordLogin bool   `json:"disable_password_login"`
	InsecureSkipVerify   bool   `json:"insecure_skip_verify"`
}

// OIDCConfigInput is submitted by admins when saving or testing OIDC configuration.
type OIDCConfigInput struct {
	Enabled              bool   `json:"enabled"`
	ProviderName         string `json:"provider_name"`
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	ClientSecret         string `json:"client_secret"`       // Empty preserves existing secret unless ClearClientSecret is true
	ClearClientSecret    bool   `json:"clear_client_secret"` // Explicitly clear client secret (for public PKCE clients)
	Scopes               string `json:"scopes"`
	AllowedUsers         string `json:"allowed_users"`
	AllowedGroups        string `json:"allowed_groups"`
	RedirectURL          string `json:"redirect_url"`
	AutoRedirect         bool   `json:"auto_redirect"`
	DisablePasswordLogin bool   `json:"disable_password_login"`
	InsecureSkipVerify   bool   `json:"insecure_skip_verify"`
}

// PublicAuthProviders is exposed to unauthenticated LoginView & ReverifyModal.
type PublicAuthProviders struct {
	PasswordEnabled bool   `json:"password_enabled"`
	OIDCEnabled     bool   `json:"oidc_enabled"`
	ProviderName    string `json:"provider_name"`
	AutoRedirect    bool   `json:"auto_redirect"`
	PanelName       string `json:"panel_name,omitempty"`
	PanelLogo       string `json:"panel_logo,omitempty"`
}

type OIDCDiscoveryDoc struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	UserInfoEndpoint         string   `json:"userinfo_endpoint"`
	JWKSURI                  string   `json:"jwks_uri"`
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported"`
}

type OIDCTestResult struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	SigningKeysCount      int    `json:"signing_keys_count"`
}

type OIDCVerifiedIdentity struct {
	Subject           string   `json:"sub"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
	Groups            []string `json:"groups"`
	Purpose           string   `json:"purpose"` // "login" | "reverify"
	SessionID         string   `json:"-"`       // Bound panel session ID for purpose="reverify"
}

func (id OIDCVerifiedIdentity) DisplayLabel() string {
	for _, v := range []string{id.Email, id.PreferredUsername, id.Name, id.Subject} {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return "oidc-user"
}

type pendingOIDCFlow struct {
	State        string
	Nonce        string
	CodeVerifier string
	RedirectURI  string
	Purpose      string
	SessionID    string
	CreatedAt    time.Time
}

type OIDCManager struct {
	store      *store.Store
	sealBox    *security.SealBox
	httpClient *http.Client // Optional custom client for hermetic unit testing

	mu    sync.Mutex
	flows map[string]pendingOIDCFlow
}

func NewOIDCManager(st *store.Store, sealBox *security.SealBox) *OIDCManager {
	return &OIDCManager{
		store:   st,
		sealBox: sealBox,
		flows:   make(map[string]pendingOIDCFlow),
	}
}

func (m *OIDCManager) SetHTTPClient(cli *http.Client) {
	m.httpClient = cli
}

func DefaultOIDCConfig() OIDCConfig {
	return OIDCConfig{
		ProviderName: "SSO 单点登录",
		Scopes:       "openid profile email",
	}
}

func (m *OIDCManager) LoadConfig(ctx context.Context) OIDCConfig {
	cfg := DefaultOIDCConfig()
	if m.store == nil {
		return cfg
	}
	raw, err := m.store.GetSetting(ctx, SettingKeyOIDC)
	if err != nil || strings.TrimSpace(raw) == "" {
		return cfg
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if strings.TrimSpace(cfg.ProviderName) == "" {
		cfg.ProviderName = "SSO 单点登录"
	}
	if strings.TrimSpace(cfg.Scopes) == "" {
		cfg.Scopes = "openid profile email"
	}
	if !cfg.Enabled {
		cfg.DisablePasswordLogin = false
		cfg.AutoRedirect = false
	}
	return cfg
}

func (m *OIDCManager) AdminView(ctx context.Context) OIDCAdminView {
	cfg := m.LoadConfig(ctx)
	return OIDCAdminView{
		Enabled:              cfg.Enabled,
		ProviderName:         cfg.ProviderName,
		IssuerURL:            cfg.IssuerURL,
		ClientID:             cfg.ClientID,
		HasClientSecret:      cfg.ClientSecretCipher != "",
		Scopes:               cfg.Scopes,
		AllowedUsers:         cfg.AllowedUsers,
		AllowedGroups:        cfg.AllowedGroups,
		RedirectURL:          cfg.RedirectURL,
		AutoRedirect:         cfg.AutoRedirect,
		DisablePasswordLogin: cfg.DisablePasswordLogin,
		InsecureSkipVerify:   cfg.InsecureSkipVerify,
	}
}

func (m *OIDCManager) PublicProviders(ctx context.Context) PublicAuthProviders {
	cfg := m.LoadConfig(ctx)
	oidcReady := cfg.Enabled && strings.TrimSpace(cfg.IssuerURL) != "" && strings.TrimSpace(cfg.ClientID) != ""
	pwdEnabled := true
	if oidcReady && cfg.DisablePasswordLogin {
		pwdEnabled = false
	}
	return PublicAuthProviders{
		PasswordEnabled: pwdEnabled,
		OIDCEnabled:     oidcReady,
		ProviderName:    cfg.ProviderName,
		AutoRedirect:    oidcReady && cfg.AutoRedirect,
	}
}

func isPublicMultiTenantIdP(issuerURL string) bool {
	u, err := url.Parse(strings.TrimSpace(issuerURL))
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, pub := range []string{
		"accounts.google.com",
		"login.microsoftonline.com",
		"sts.windows.net",
		"gitlab.com",
		"github.com",
		"appleid.apple.com",
	} {
		if h == pub || strings.HasSuffix(h, "."+pub) {
			return true
		}
	}
	return false
}

func validateIssuerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("OIDC Issuer URL 格式无效（示例：https://auth.example.com/application/o/zeropanel/）")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("OIDC Issuer URL 必须使用 https:// 协议（仅本机回环地址允许 http://）")
}

func (m *OIDCManager) SaveConfig(ctx context.Context, in OIDCConfigInput) (OIDCAdminView, error) {
	prev := m.LoadConfig(ctx)

	issuer := strings.TrimSpace(in.IssuerURL)
	clientID := strings.TrimSpace(in.ClientID)
	provName := strings.TrimSpace(in.ProviderName)
	if provName == "" {
		provName = "SSO 单点登录"
	}
	scopes := strings.TrimSpace(in.Scopes)
	if scopes == "" {
		scopes = "openid profile email"
	}
	// Ensure "openid" scope is always present
	scopeParts := strings.Fields(scopes)
	hasOpenID := false
	for _, sp := range scopeParts {
		if sp == "openid" {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		scopeParts = append([]string{"openid"}, scopeParts...)
		scopes = strings.Join(scopeParts, " ")
	}

	redirectURL := strings.TrimSpace(in.RedirectURL)
	if redirectURL != "" {
		ru, err := url.Parse(redirectURL)
		if err != nil || (ru.Scheme != "https" && ru.Scheme != "http") || ru.Host == "" {
			return OIDCAdminView{}, errors.New("自定义回调地址 (Redirect URL) 必须为完整的 http(s):// 地址")
		}
	}

	if in.Enabled {
		if err := validateIssuerURL(issuer); err != nil {
			return OIDCAdminView{}, err
		}
		if clientID == "" {
			return OIDCAdminView{}, errors.New("启用 OIDC 登录必须填写 Client ID")
		}
		if isPublicMultiTenantIdP(issuer) &&
			len(splitAllowList(in.AllowedUsers)) == 0 &&
			len(splitAllowList(in.AllowedGroups)) == 0 {
			return OIDCAdminView{}, errors.New("使用公共多租户身份源（如 Google / Microsoft / GitLab）时，必须配置「允许登录的账号白名单」或「用户组白名单」以防越权登录")
		}
	}

	cipherSecret := prev.ClientSecretCipher
	if in.ClearClientSecret {
		cipherSecret = ""
	} else if strings.TrimSpace(in.ClientSecret) != "" {
		if m.sealBox == nil {
			return OIDCAdminView{}, errors.New("密钥加密模块未初始化")
		}
		enc, err := m.sealBox.Encrypt("oidc", []byte(strings.TrimSpace(in.ClientSecret)))
		if err != nil {
			return OIDCAdminView{}, err
		}
		cipherSecret = enc
	}

	next := OIDCConfig{
		Enabled:              in.Enabled,
		ProviderName:         provName,
		IssuerURL:            issuer,
		ClientID:             clientID,
		ClientSecretCipher:   cipherSecret,
		Scopes:               scopes,
		AllowedUsers:         strings.TrimSpace(in.AllowedUsers),
		AllowedGroups:        strings.TrimSpace(in.AllowedGroups),
		RedirectURL:          redirectURL,
		AutoRedirect:         in.Enabled && in.AutoRedirect,
		DisablePasswordLogin: in.Enabled && in.DisablePasswordLogin,
		InsecureSkipVerify:   in.InsecureSkipVerify,
	}

	raw, err := json.Marshal(next)
	if err != nil {
		return OIDCAdminView{}, err
	}
	if err := m.store.SetSetting(ctx, SettingKeyOIDC, string(raw)); err != nil {
		return OIDCAdminView{}, err
	}
	return m.AdminView(ctx), nil
}

// DisableOIDC turns off OIDC and restores local password login (used by emergency `zp oidc off` CLI).
func DisableOIDCInStore(ctx context.Context, st *store.Store) error {
	raw, err := st.GetSetting(ctx, SettingKeyOIDC)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var cfg OIDCConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return st.DeleteSetting(ctx, SettingKeyOIDC)
	}
	cfg.Enabled = false
	cfg.DisablePasswordLogin = false
	cfg.AutoRedirect = false
	updated, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, SettingKeyOIDC, string(updated))
}

func (m *OIDCManager) decryptClientSecret(cfg OIDCConfig) string {
	if cfg.ClientSecretCipher == "" || m.sealBox == nil {
		return ""
	}
	plain, err := m.sealBox.Decrypt("oidc", cfg.ClientSecretCipher)
	if err != nil {
		return ""
	}
	return string(plain)
}

func (m *OIDCManager) clientFor(insecure bool) *http.Client {
	if m.httpClient != nil {
		return m.httpClient
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecure,
			},
		},
	}
}

func (m *OIDCManager) Discover(ctx context.Context, issuerURL string, insecure bool) (*OIDCDiscoveryDoc, error) {
	if err := validateIssuerURL(issuerURL); err != nil {
		return nil, err
	}
	discURL := strings.TrimRight(strings.TrimSpace(issuerURL), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.clientFor(insecure).Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OIDC Discovery 端点失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC Discovery 返回 HTTP %d (%s)", resp.StatusCode, discURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	var doc OIDCDiscoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("解析 OIDC Discovery JSON 失败: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, errors.New("OIDC Discovery 缺少 authorization_endpoint / token_endpoint / jwks_uri 字段")
	}
	return &doc, nil
}

func (m *OIDCManager) TestDiscovery(ctx context.Context, issuerURL string, insecure bool) (*OIDCTestResult, error) {
	doc, err := m.Discover(ctx, issuerURL, insecure)
	if err != nil {
		return nil, err
	}
	jwks, err := m.fetchJWKS(ctx, doc.JWKSURI, insecure)
	if err != nil {
		return nil, err
	}
	return &OIDCTestResult{
		Issuer:                doc.Issuer,
		AuthorizationEndpoint: doc.AuthorizationEndpoint,
		TokenEndpoint:         doc.TokenEndpoint,
		UserInfoEndpoint:      doc.UserInfoEndpoint,
		JWKSURI:               doc.JWKSURI,
		SigningKeysCount:      len(jwks.Keys),
	}, nil
}

// BeginFlow creates a PKCE S256 + state + nonce authorization redirect URL.
func (m *OIDCManager) BeginFlow(ctx context.Context, defaultRedirectURI, purpose string, now time.Time) (authURL, state string, err error) {
	return m.BeginFlowForSession(ctx, defaultRedirectURI, purpose, "", now)
}

func (m *OIDCManager) BeginFlowForSession(ctx context.Context, defaultRedirectURI, purpose, sessionID string, now time.Time) (authURL, state string, err error) {
	cfg := m.LoadConfig(ctx)
	if !cfg.Enabled || strings.TrimSpace(cfg.IssuerURL) == "" || strings.TrimSpace(cfg.ClientID) == "" {
		return "", "", errors.New("OIDC 单点登录尚未启用或配置不完整")
	}
	if purpose != "reverify" {
		purpose = "login"
		sessionID = ""
	}

	doc, err := m.Discover(ctx, cfg.IssuerURL, cfg.InsecureSkipVerify)
	if err != nil {
		return "", "", err
	}

	state, err = security.RandomToken(24)
	if err != nil {
		return "", "", err
	}
	nonce, err := security.RandomToken(24)
	if err != nil {
		return "", "", err
	}
	verifier, err := security.RandomToken(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	redirectURI := strings.TrimSpace(cfg.RedirectURL)
	if redirectURI == "" {
		redirectURI = defaultRedirectURI
	}

	m.mu.Lock()
	for k, f := range m.flows {
		if now.Sub(f.CreatedAt) > oidcFlowTTL {
			delete(m.flows, k)
		}
	}
	if len(m.flows) >= maxPendingOIDCFlows {
		// Evict oldest entry to bound memory
		var oldestKey string
		var oldestTime time.Time
		for k, f := range m.flows {
			if oldestKey == "" || f.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = f.CreatedAt
			}
		}
		if oldestKey != "" {
			delete(m.flows, oldestKey)
		}
	}
	m.flows[state] = pendingOIDCFlow{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		Purpose:      purpose,
		SessionID:    strings.TrimSpace(sessionID),
		CreatedAt:    now,
	}
	m.mu.Unlock()

	authEndpoint, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", "", fmt.Errorf("无效 authorization_endpoint: %w", err)
	}
	q := authEndpoint.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", cfg.Scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authEndpoint.RawQuery = q.Encode()

	return authEndpoint.String(), state, nil
}

// CompleteFlow validates state cookie + PKCE code exchange + JWKS ID Token signature + UserInfo + allowlist.
func (m *OIDCManager) CompleteFlow(ctx context.Context, cookieState, queryState, code string, now time.Time) (*OIDCVerifiedIdentity, error) {
	cookieState = strings.TrimSpace(cookieState)
	queryState = strings.TrimSpace(queryState)
	code = strings.TrimSpace(code)

	if cookieState == "" || queryState == "" || subtle.ConstantTimeCompare([]byte(cookieState), []byte(queryState)) != 1 {
		return nil, errors.New("OIDC 登录状态校验失败 (state 不匹配或已过期)，请重新发起登录")
	}
	if code == "" {
		return nil, errors.New("身份源未返回有效的授权码 (code)")
	}

	m.mu.Lock()
	flow, ok := m.flows[queryState]
	if ok {
		delete(m.flows, queryState) // Strictly single-use
	}
	m.mu.Unlock()

	if !ok || now.Sub(flow.CreatedAt) > oidcFlowTTL {
		return nil, errors.New("OIDC 登录会话已超时或已被使用，请重新登录")
	}

	cfg := m.LoadConfig(ctx)
	if !cfg.Enabled {
		return nil, errors.New("OIDC 单点登录已关闭")
	}
	doc, err := m.Discover(ctx, cfg.IssuerURL, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}

	// Exchange authorization code + PKCE verifier at token_endpoint
	clientSecret := m.decryptClientSecret(cfg)
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", flow.RedirectURI)
	form.Set("code_verifier", flow.CodeVerifier)

	useBasic := clientSecret != "" && prefersClientSecretBasic(doc.TokenEndpointAuthMethods)
	if !useBasic {
		form.Set("client_id", cfg.ClientID)
		if clientSecret != "" {
			form.Set("client_secret", clientSecret)
		}
	}

	tokReq, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Accept", "application/json")
	if useBasic {
		tokReq.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(clientSecret))
	}

	tokResp, err := m.clientFor(cfg.InsecureSkipVerify).Do(tokReq)
	if err != nil {
		return nil, fmt.Errorf("请求 OIDC Token 端点失败: %w", err)
	}
	defer tokResp.Body.Close()
	tokBytes, _ := io.ReadAll(io.LimitReader(tokResp.Body, 512*1024))
	if tokResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC Token 交换失败 (HTTP %d)", tokResp.StatusCode)
	}

	var tokenPayload struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(tokBytes, &tokenPayload); err != nil || tokenPayload.IDToken == "" {
		return nil, errors.New("身份源响应缺少有效的 id_token")
	}

	jwks, err := m.fetchJWKS(ctx, doc.JWKSURI, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}

	claims, err := verifyAndParseIDToken(tokenPayload.IDToken, jwks, doc.Issuer, cfg.IssuerURL, cfg.ClientID, flow.Nonce, now)
	if err != nil {
		return nil, err
	}

	identity := extractIdentityFromClaims(claims)
	identity.Purpose = flow.Purpose
	identity.SessionID = flow.SessionID

	// Enrich from userinfo_endpoint when email/username/groups are missing from id_token
	needGroups := len(splitAllowList(cfg.AllowedGroups)) > 0 && len(identity.Groups) == 0
	if tokenPayload.AccessToken != "" && doc.UserInfoEndpoint != "" && (identity.Email == "" || needGroups) {
		if uiClaims, uiErr := m.fetchUserInfo(ctx, doc.UserInfoEndpoint, tokenPayload.AccessToken, cfg.InsecureSkipVerify); uiErr == nil {
			if uiSub, _ := uiClaims["sub"].(string); uiSub == "" || uiSub == identity.Subject {
				mergeUserInfo(&identity, uiClaims)
			}
		}
	}

	if err := authorizeOIDCIdentity(cfg, identity); err != nil {
		return nil, err
	}

	return &identity, nil
}

func prefersClientSecretBasic(methods []string) bool {
	if len(methods) == 0 {
		return true
	}
	hasBasic := false
	hasPost := false
	for _, m := range methods {
		switch strings.TrimSpace(m) {
		case "client_secret_basic":
			hasBasic = true
		case "client_secret_post":
			hasPost = true
		}
	}
	if hasBasic {
		return true
	}
	return !hasPost
}

func (m *OIDCManager) fetchUserInfo(ctx context.Context, endpoint, accessToken string, insecure bool) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := m.clientFor(insecure).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- JWKS & Pure-Stdlib JWT Signature Verification ---

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (m *OIDCManager) fetchJWKS(ctx context.Context, jwksURI string, insecure bool) (*jwksDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := m.clientFor(insecure).Do(req)
	if err != nil {
		return nil, fmt.Errorf("获取 OIDC JWKS 公钥集失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC JWKS 返回 HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	var doc jwksDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("解析 JWKS JSON 失败: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("OIDC JWKS 中未包含任何签名公钥")
	}
	return &doc, nil
}

func verifyAndParseIDToken(rawJWT string, jwks *jwksDoc, discoveredIssuer, configuredIssuer, clientID, expectedNonce string, now time.Time) (map[string]any, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("无效的 ID Token 格式")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("解析 ID Token Header 失败")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("解析 ID Token Payload 失败")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("解析 ID Token Signature 失败")
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg == "" || hdr.Alg == "none" {
		return nil, errors.New("不支持或缺失的 ID Token 签名算法")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	sigValid := false
	for _, k := range jwks.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if hdr.Kid != "" && k.Kid != "" && hdr.Kid != k.Kid {
			continue
		}
		if verifyJWKSignature(k, hdr.Alg, signingInput, sigBytes) == nil {
			sigValid = true
			break
		}
	}
	if !sigValid {
		return nil, errors.New("ID Token 签名验证未通过 (JWKS 公钥不匹配或已被篡改)")
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("解析 ID Token Claims 失败")
	}

	// 1. Issuer validation (normalize trailing slash for Authentik/Keycloak compatibility)
	iss, _ := claims["iss"].(string)
	normIss := strings.TrimRight(strings.TrimSpace(iss), "/")
	normDisc := strings.TrimRight(strings.TrimSpace(discoveredIssuer), "/")
	normCfg := strings.TrimRight(strings.TrimSpace(configuredIssuer), "/")
	if normIss == "" || (normIss != normDisc && normIss != normCfg) {
		return nil, fmt.Errorf("ID Token issuer 不匹配 (收到 %q)", iss)
	}

	// 2. Audience validation
	if !claimAudienceContains(claims["aud"], clientID) {
		return nil, errors.New("ID Token audience (aud) 与当前 Client ID 不匹配")
	}

	// 3. Expiration & NotBefore validation (with 60s clock skew leeway)
	expUnix, ok := claimInt64(claims["exp"])
	if !ok || now.Add(-oidcClockSkewLeeway).Unix() >= expUnix {
		return nil, errors.New("ID Token 已过期 (exp)")
	}
	if nbfUnix, hasNbf := claimInt64(claims["nbf"]); hasNbf && now.Add(oidcClockSkewLeeway).Unix() < nbfUnix {
		return nil, errors.New("ID Token 尚未生效 (nbf)")
	}

	// 4. Nonce validation (prevents token replay)
	nonceClaim, _ := claims["nonce"].(string)
	if expectedNonce != "" && subtle.ConstantTimeCompare([]byte(nonceClaim), []byte(expectedNonce)) != 1 {
		return nil, errors.New("ID Token nonce 校验不匹配")
	}

	// 5. Subject must exist
	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return nil, errors.New("ID Token 缺少 sub 唯一主体标识")
	}

	return claims, nil
}

func verifyJWKSignature(k jwkKey, alg string, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		if k.Kty != "RSA" {
			return errors.New("key type mismatch")
		}
		pub, err := parseRSAJWK(k)
		if err != nil {
			return err
		}
		hashAlg, digest := hashForAlg(alg, signingInput)
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, hashAlg, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		return rsa.VerifyPKCS1v15(pub, hashAlg, digest, sig)

	case "ES256", "ES384", "ES512":
		if k.Kty != "EC" {
			return errors.New("key type mismatch")
		}
		pub, keyBytes, err := parseECJWK(k)
		if err != nil {
			return err
		}
		_, digest := hashForAlg(alg, signingInput)
		// RFC 7518 §3.4: JWS ECDSA signature is fixed-length raw R || S
		if len(sig) == 2*keyBytes {
			r := new(big.Int).SetBytes(sig[:keyBytes])
			s := new(big.Int).SetBytes(sig[keyBytes:])
			if ecdsa.Verify(pub, digest, r, s) {
				return nil
			}
		} else if ecdsa.VerifyASN1(pub, digest, sig) {
			return nil
		}
		return errors.New("ECDSA signature invalid")

	case "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			return errors.New("key type mismatch")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return errors.New("invalid Ed25519 JWK")
		}
		if !ed25519.Verify(ed25519.PublicKey(xBytes), signingInput, sig) {
			return errors.New("EdDSA signature invalid")
		}
		return nil

	default:
		return fmt.Errorf("unsupported JWS alg %q", alg)
	}
}

func parseRSAJWK(k jwkKey) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, errors.New("invalid RSA exponent")
	}
	eInt := new(big.Int).SetBytes(eBytes).Int64()
	if eInt <= 1 {
		return nil, errors.New("invalid RSA exponent value")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eInt),
	}, nil
}

func parseECJWK(k jwkKey) (*ecdsa.PublicKey, int, error) {
	var curve elliptic.Curve
	var keyBytes int
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
		keyBytes = 32
	case "P-384":
		curve = elliptic.P384()
		keyBytes = 48
	case "P-521":
		curve = elliptic.P521()
		keyBytes = 66
	default:
		return nil, 0, fmt.Errorf("unsupported EC curve %q", k.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, 0, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, 0, err
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, 0, errors.New("EC point not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, keyBytes, nil
}

func hashForAlg(alg string, data []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "PS384", "ES384":
		h := sha512.Sum384(data)
		return crypto.SHA384, h[:]
	case "RS512", "PS512", "ES512":
		h := sha512.Sum512(data)
		return crypto.SHA512, h[:]
	default:
		h := sha256.Sum256(data)
		return crypto.SHA256, h[:]
	}
}

func claimAudienceContains(raw any, clientID string) bool {
	switch v := raw.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func claimInt64(raw any) (int64, bool) {
	switch v := raw.(type) {
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case int64:
		return v, true
	}
	return 0, false
}

func extractIdentityFromClaims(claims map[string]any) OIDCVerifiedIdentity {
	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	prefUser, _ := claims["preferred_username"].(string)
	name, _ := claims["name"].(string)

	emailVerified := false // Fail-closed: require explicit email_verified=true from IdP before trusting email allowlists
	if ev, exists := claims["email_verified"]; exists {
		switch b := ev.(type) {
		case bool:
			emailVerified = b
		case string:
			emailVerified = strings.EqualFold(b, "true")
		}
	}

	return OIDCVerifiedIdentity{
		Subject:           strings.TrimSpace(sub),
		Email:             strings.TrimSpace(email),
		EmailVerified:     emailVerified,
		PreferredUsername: strings.TrimSpace(prefUser),
		Name:              strings.TrimSpace(name),
		Groups:            extractClaimStringSlice(claims, "groups", "roles"),
	}
}

func mergeUserInfo(id *OIDCVerifiedIdentity, ui map[string]any) {
	uiExt := extractIdentityFromClaims(ui)
	if id.Email == "" && uiExt.Email != "" {
		id.Email = uiExt.Email
		id.EmailVerified = uiExt.EmailVerified
	} else if id.Email != "" && !id.EmailVerified && uiExt.EmailVerified && strings.EqualFold(id.Email, uiExt.Email) {
		id.EmailVerified = true
	}
	if id.PreferredUsername == "" && uiExt.PreferredUsername != "" {
		id.PreferredUsername = uiExt.PreferredUsername
	}
	if id.Name == "" && uiExt.Name != "" {
		id.Name = uiExt.Name
	}
	if len(uiExt.Groups) > 0 {
		seen := make(map[string]bool)
		for _, g := range id.Groups {
			seen[g] = true
		}
		for _, g := range uiExt.Groups {
			if !seen[g] {
				seen[g] = true
				id.Groups = append(id.Groups, g)
			}
		}
	}
}

func extractClaimStringSlice(claims map[string]any, keys ...string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, k := range keys {
		switch v := claims[k].(type) {
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					s = strings.TrimSpace(s)
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
		case string:
			for _, part := range strings.Fields(strings.ReplaceAll(v, ",", " ")) {
				if !seen[part] {
					seen[part] = true
					out = append(out, part)
				}
			}
		}
	}
	return out
}

func splitAllowList(raw string) []string {
	replacer := strings.NewReplacer("\r\n", ",", "\n", ",", ";", ",")
	var out []string
	for _, item := range strings.Split(replacer.Replace(raw), ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func authorizeOIDCIdentity(cfg OIDCConfig, id OIDCVerifiedIdentity) error {
	allowedUsers := splitAllowList(cfg.AllowedUsers)
	allowedGroups := splitAllowList(cfg.AllowedGroups)

	// Neither configured -> trust all users authorized for this Client ID by private IdP
	if len(allowedUsers) == 0 && len(allowedGroups) == 0 {
		return nil
	}

	for _, allowed := range allowedUsers {
		if allowed == id.Subject {
			return nil
		}
		if id.PreferredUsername != "" && strings.EqualFold(allowed, id.PreferredUsername) {
			return nil
		}
		if id.Email != "" && id.EmailVerified && strings.EqualFold(allowed, id.Email) {
			return nil
		}
	}

	for _, allowedGrp := range allowedGroups {
		for _, userGrp := range id.Groups {
			if strings.EqualFold(allowedGrp, userGrp) {
				return nil
			}
		}
	}

	return fmt.Errorf("OIDC 账号 %q 未在 ZeroPanel 授权白名单内，拒绝登录", id.DisplayLabel())
}
