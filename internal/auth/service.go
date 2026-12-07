package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

const (
	SessionCookieName  = "zp_session"
	HeaderCSRFToken    = "X-CSRF-Token"
	SessionIdleTimeout = 12 * time.Hour
	SessionMaxLifetime = 7 * 24 * time.Hour
	ReverifyWindow     = 10 * time.Minute // §5.2 Rule 5: 10 minutes step-up window
	MaxBackoffDuration = 5 * time.Minute
	BackoffResetWindow = 15 * time.Minute
	APIKeyPrefix       = "zp_live_"
)

var (
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	ErrMFARequired        = errors.New("请输入双因素认证码或恢复码")
	ErrMFAInvalid         = errors.New("双因素认证码或恢复码无效")
	ErrRateLimited        = errors.New("登录尝试次数过多，请稍后再试")
	ErrUnauthorized       = errors.New("未登录或会话已过期")
	ErrCSRFInvalid        = errors.New("无效或缺失的 CSRF 令牌")
	ErrReverifyRequired   = errors.New("敏感操作需要先通过二次验证")
)

type loginBucket struct {
	failures  int
	lastFail  time.Time
	lockedTil time.Time
}

type Service struct {
	store   *store.Store
	sealBox *security.SealBox

	mu      sync.Mutex
	buckets map[string]*loginBucket
}

func NewService(st *store.Store, sealBox *security.SealBox) *Service {
	return &Service{
		store:   st,
		sealBox: sealBox,
		buckets: make(map[string]*loginBucket),
	}
}

type LoginResult struct {
	RawToken string
	Session  *store.Session
	User     *store.User
}

func (s *Service) Login(ctx context.Context, username, password, totpCode, clientIP, userAgent string, now time.Time) (*LoginResult, error) {
	username = strings.TrimSpace(username)
	totpCode = strings.TrimSpace(totpCode)
	if username == "" || password == "" {
		return nil, ErrInvalidCredentials
	}

	if wait := s.checkBackoff(clientIP, username, now); wait > 0 {
		return nil, fmt.Errorf("%w (%d 秒后重试)", ErrRateLimited, int(wait.Seconds())+1)
	}

	user, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		// Dummy work to prevent timing username enumeration.
		_, _ = security.VerifyPassword(password, "$argon2id$v=19$m=65536,t=3,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		s.recordFailure(clientIP, username, now)
		_ = s.store.WriteAudit(ctx, username, clientIP, "auth.login", "panel", "failed", "unknown_user")
		return nil, ErrInvalidCredentials
	}

	ok, err := security.VerifyPassword(password, user.PasswordHash)
	if err != nil || !ok {
		s.recordFailure(clientIP, username, now)
		_ = s.store.WriteAudit(ctx, username, clientIP, "auth.login", "panel", "failed", "bad_password")
		return nil, ErrInvalidCredentials
	}

	// Enforce TOTP / Recovery code when 2FA is enabled (§11)
	if user.TOTPEnabled {
		if totpCode == "" {
			return nil, ErrMFARequired
		}
		verified, usedRecovery, err := s.verifyUserMFA(ctx, user, totpCode, now)
		if err != nil || !verified {
			s.recordFailure(clientIP, username, now)
			_ = s.store.WriteAudit(ctx, username, clientIP, "auth.login", "panel", "failed", "bad_totp")
			return nil, ErrMFAInvalid
		}
		if usedRecovery {
			_ = s.store.WriteAudit(ctx, username, clientIP, "auth.recovery_code_used", "panel", "success", "")
		}
	}

	s.clearFailures(clientIP, username)
	res, err := s.IssueSessionForUser(ctx, user, clientIP, userAgent, now)
	if err != nil {
		return nil, err
	}
	_ = s.store.WriteAudit(ctx, user.Username, clientIP, "auth.login", "panel", "success", "")
	return res, nil
}

// IssueSessionForUser creates a fresh authenticated session with CSRF token and initial 10-minute ReverifiedAt stamp.
func (s *Service) IssueSessionForUser(ctx context.Context, user *store.User, clientIP, userAgent string, now time.Time) (*LoginResult, error) {
	_ = s.store.DeleteExpiredSessions(ctx, now)

	rawToken, err := security.RandomToken(32)
	if err != nil {
		return nil, err
	}
	sessID, err := security.RandomToken(16)
	if err != nil {
		return nil, err
	}
	csrfToken, err := security.RandomToken(24)
	if err != nil {
		return nil, err
	}

	reverified := now
	sess := &store.Session{
		ID:           sessID,
		TokenHash:    security.SHA256Hex(rawToken),
		CSRFToken:    csrfToken,
		UserID:       user.ID,
		Username:     user.Username,
		IP:           clientIP,
		UserAgent:    truncate(userAgent, 256),
		CreatedAt:    now,
		LastSeenAt:   now,
		ExpiresAt:    now.Add(SessionMaxLifetime),
		ReverifiedAt: &reverified,
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}

	return &LoginResult{
		RawToken: rawToken,
		Session:  sess,
		User:     user,
	}, nil
}

func (s *Service) verifyUserMFA(ctx context.Context, user *store.User, code string, now time.Time) (verified bool, usedRecovery bool, err error) {
	if s.sealBox != nil && user.TOTPSecret != "" {
		plainSecretBytes, err := s.sealBox.Decrypt("totp", user.TOTPSecret)
		if err == nil && security.VerifyTOTPCode(string(plainSecretBytes), code, now) {
			return true, false, nil
		}
	}

	// Check recovery codes
	if user.RecoveryCodes != "" {
		var storedHashes []string
		if err := json.Unmarshal([]byte(user.RecoveryCodes), &storedHashes); err == nil && len(storedHashes) > 0 {
			remaining, matched := security.ConsumeRecoveryCode(storedHashes, code)
			if matched {
				remBytes, _ := json.Marshal(remaining)
				if err := s.store.UpdateUserRecoveryCodes(ctx, user.ID, string(remBytes)); err != nil {
					return false, false, err
				}
				return true, true, nil
			}
		}
	}
	return false, false, nil
}

// Prepare2FA generates a new Base32 TOTP secret and otpauth URI before activation.
func (s *Service) Prepare2FA(username string) (secret, uri string, err error) {
	secret, err = security.GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	return secret, security.BuildOTPAuthURI("ZeroPanel", username, secret), nil
}

// Enable2FA validates the user's 6-digit TOTP code, encrypts the secret with SealBox, and generates 8 recovery codes.
func (s *Service) Enable2FA(ctx context.Context, userID int64, username, plainSecret, code, clientIP string, now time.Time) ([]string, error) {
	if s.sealBox == nil {
		return nil, errors.New("encryption box not initialized")
	}
	if !security.VerifyTOTPCode(plainSecret, code, now) {
		return nil, security.ErrInvalidTOTP
	}
	encryptedSecret, err := s.sealBox.Encrypt("totp", []byte(strings.TrimSpace(plainSecret)))
	if err != nil {
		return nil, err
	}
	plainRecovery, recoveryHashes, err := security.GenerateRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	hashesJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return nil, err
	}
	if err := s.store.EnableUser2FA(ctx, userID, encryptedSecret, string(hashesJSON)); err != nil {
		return nil, err
	}
	_ = s.store.WriteAudit(ctx, username, clientIP, "security.enable_2fa", username, "success", "")
	return plainRecovery, nil
}

func (s *Service) Disable2FA(ctx context.Context, userID int64, username, clientIP string) error {
	if err := s.store.DisableUser2FA(ctx, userID); err != nil {
		return err
	}
	_ = s.store.WriteAudit(ctx, username, clientIP, "security.disable_2fa", username, "success", "")
	return nil
}

// ReverifySession performs step-up verification (§5.2 Rule 5) using password or 2FA code, refreshing reverified_at.
func (s *Service) ReverifySession(ctx context.Context, sessionID, password, totpCode, clientIP string, now time.Time) error {
	sess, err := s.store.GetSessionByID(ctx, sessionID)
	if err != nil {
		return ErrUnauthorized
	}
	user, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil {
		return ErrUnauthorized
	}

	verified := false
	if password != "" {
		if ok, err := security.VerifyPassword(password, user.PasswordHash); err == nil && ok {
			verified = true
		}
	}
	if !verified && totpCode != "" && user.TOTPEnabled {
		if ok, _, err := s.verifyUserMFA(ctx, user, totpCode, now); err == nil && ok {
			verified = true
		}
	}
	if !verified {
		_ = s.store.WriteAudit(ctx, user.Username, clientIP, "auth.reverify", "panel", "failed", "")
		return errors.New("二次验证失败：密码或双因素验证码不正确")
	}

	if err := s.store.UpdateSessionReverified(ctx, sessionID, now); err != nil {
		return err
	}
	_ = s.store.WriteAudit(ctx, user.Username, clientIP, "auth.reverify", "panel", "success", "")
	return nil
}

func (s *Service) IsSessionRecentlyReverified(ctx context.Context, sessionID string, now time.Time) bool {
	if sessionID == "" {
		return false
	}
	// API-key authenticated requests have sessionID starting with "apikey:"
	if strings.HasPrefix(sessionID, "apikey:") {
		return true
	}
	sess, err := s.store.GetSessionByID(ctx, sessionID)
	if err != nil || sess.ReverifiedAt == nil {
		return false
	}
	return now.Sub(*sess.ReverifiedAt) <= ReverifyWindow
}

func (s *Service) Logout(ctx context.Context, rawToken, clientIP string) error {
	if rawToken == "" {
		return nil
	}
	hash := security.SHA256Hex(rawToken)
	if sess, err := s.store.GetSessionByTokenHash(ctx, hash); err == nil {
		_ = s.store.WriteAudit(ctx, sess.Username, clientIP, "auth.logout", "panel", "success", "")
	}
	return s.store.DeleteSessionByTokenHash(ctx, hash)
}

func (s *Service) ValidateRequestSession(ctx context.Context, rawToken, method, csrfToken, clientIP string, now time.Time) (*store.Session, error) {
	if rawToken == "" {
		return nil, ErrUnauthorized
	}
	tokenHash := security.SHA256Hex(rawToken)
	sess, err := s.store.GetSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, ErrUnauthorized
	}
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > SessionIdleTimeout {
		_ = s.store.DeleteSessionByTokenHash(ctx, tokenHash)
		return nil, ErrUnauthorized
	}

	// Enforce optional session IP binding (§11)
	if bindSetting, err := s.store.GetSetting(ctx, "session_bind_ip"); err == nil && bindSetting == "true" {
		if sess.IP != "" && clientIP != "" && sess.IP != clientIP {
			return nil, ErrUnauthorized
		}
	}

	if requiresCSRF(method) {
		if csrfToken == "" || subtle.ConstantTimeCompare([]byte(csrfToken), []byte(sess.CSRFToken)) != 1 {
			return nil, ErrCSRFInvalid
		}
	}
	if now.Sub(sess.LastSeenAt) > 30*time.Second {
		_ = s.store.TouchSession(ctx, sess.ID, now)
	}
	return sess, nil
}

// CreateAPIKey generates a new API key (shown once), storing only its SHA-256 hash (§11).
func (s *Service) CreateAPIKey(ctx context.Context, userID int64, username, name string, scopes []string, ttlDays int, clientIP string) (plainKey string, record *store.APIKey, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, errors.New("API Key 名称不能为空")
	}
	randPart, err := security.RandomToken(24)
	if err != nil {
		return "", nil, err
	}
	plainKey = APIKeyPrefix + randPart
	keyHash := security.SHA256Hex(plainKey)

	if len(scopes) == 0 {
		scopes = []string{"*"}
	}
	scopesBytes, _ := json.Marshal(scopes)
	var exp *time.Time
	if ttlDays > 0 {
		t := time.Now().UTC().AddDate(0, 0, ttlDays)
		exp = &t
	}

	rec, err := s.store.CreateAPIKey(ctx, name, keyHash, string(scopesBytes), userID, exp)
	if err != nil {
		return "", nil, err
	}
	_ = s.store.WriteAudit(ctx, username, clientIP, "apikey.create", name, "success", "")
	return plainKey, rec, nil
}

func (s *Service) ValidateAPIKey(ctx context.Context, bearerToken string, now time.Time) (*store.APIKey, string, error) {
	tok := strings.TrimSpace(bearerToken)
	if !strings.HasPrefix(tok, APIKeyPrefix) {
		return nil, "", ErrUnauthorized
	}
	keyHash := security.SHA256Hex(tok)
	rec, username, err := s.store.LookupAPIKeyByHash(ctx, keyHash)
	if err != nil {
		return nil, "", ErrUnauthorized
	}
	if rec.ExpiresAt != nil && now.After(*rec.ExpiresAt) {
		return nil, "", ErrUnauthorized
	}
	if rec.LastUsedAt == nil || now.Sub(*rec.LastUsedAt) > time.Minute {
		_ = s.store.TouchAPIKey(ctx, rec.ID, now)
	}
	return rec, username, nil
}

func requiresCSRF(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func (s *Service) checkBackoff(ip, username string, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()

	var maxWait time.Duration
	for _, key := range []string{"ip:" + ip, "user:" + strings.ToLower(username)} {
		b, ok := s.buckets[key]
		if !ok {
			continue
		}
		if now.Sub(b.lastFail) > BackoffResetWindow {
			delete(s.buckets, key)
			continue
		}
		if now.Before(b.lockedTil) {
			if rem := b.lockedTil.Sub(now); rem > maxWait {
				maxWait = rem
			}
		}
	}
	return maxWait
}

func (s *Service) recordFailure(ip, username string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.buckets) > 4096 {
		for k, b := range s.buckets {
			if now.Sub(b.lastFail) > BackoffResetWindow {
				delete(s.buckets, k)
			}
		}
	}
	for _, key := range []string{"ip:" + ip, "user:" + strings.ToLower(username)} {
		b, ok := s.buckets[key]
		if !ok {
			b = &loginBucket{}
			s.buckets[key] = b
		}
		b.failures++
		b.lastFail = now
		if b.failures >= 3 {
			shift := b.failures - 3
			if shift > 8 {
				shift = 8
			}
			delay := time.Duration(1<<shift) * time.Second
			if delay > MaxBackoffDuration {
				delay = MaxBackoffDuration
			}
			b.lockedTil = now.Add(delay)
		}
	}
}

func (s *Service) clearFailures(ip, username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.buckets, "ip:"+ip)
	delete(s.buckets, "user:"+strings.ToLower(username))
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
