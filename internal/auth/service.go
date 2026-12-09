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
	inFlight  int
	lastFail  time.Time
	lockedTil time.Time
}

type Service struct {
	store   *store.Store
	sealBox *security.SealBox

	argonSem chan struct{}

	mu           sync.Mutex
	buckets      map[string]*loginBucket
	lastTOTPStep map[int64]int64
}

func NewService(st *store.Store, sealBox *security.SealBox) *Service {
	return &Service{
		store:        st,
		sealBox:      sealBox,
		argonSem:     make(chan struct{}, 4),
		buckets:      make(map[string]*loginBucket),
		lastTOTPStep: make(map[int64]int64),
	}
}

func (s *Service) verifyPasswordBounded(ctx context.Context, password, hash string) (bool, error) {
	if s.argonSem != nil {
		select {
		case s.argonSem <- struct{}{}:
			defer func() { <-s.argonSem }()
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return security.VerifyPassword(password, hash)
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

	if wait, reserved := s.tryBeginAttempt("ip:"+clientIP, "user:"+strings.ToLower(username), now); wait > 0 || !reserved {
		if wait > 0 {
			return nil, fmt.Errorf("%w (%d 秒后重试)", ErrRateLimited, int(wait.Seconds())+1)
		}
		return nil, fmt.Errorf("%w (并发认证请求过多)", ErrRateLimited)
	}
	defer s.endAttempt("ip:"+clientIP, "user:"+strings.ToLower(username))

	user, err := s.store.GetUserByUsername(ctx, username)
	if err != nil {
		// Dummy work to prevent timing username enumeration.
		_, _ = s.verifyPasswordBounded(ctx, password, "$argon2id$v=19$m=65536,t=3,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		s.recordFailure(clientIP, username, now)
		_ = s.store.WriteAudit(ctx, username, clientIP, "auth.login", "panel", "failed", "unknown_user")
		return nil, ErrInvalidCredentials
	}

	ok, err := s.verifyPasswordBounded(ctx, password, user.PasswordHash)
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
		if err == nil {
			if step, ok := security.VerifyTOTPCodeStep(string(plainSecretBytes), code, now); ok {
				// Prevent replay of an already-consumed TOTP time step within its 90s validity window.
				s.mu.Lock()
				if s.lastTOTPStep == nil {
					s.lastTOTPStep = make(map[int64]int64)
				}
				if last, seen := s.lastTOTPStep[user.ID]; seen && step <= last {
					s.mu.Unlock()
					return false, false, nil
				}
				s.lastTOTPStep[user.ID] = step
				s.mu.Unlock()
				return true, false, nil
			}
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

	reverifySessKey := "reverify:sess:" + sessionID
	reverifyUserKey := "reverify:user:" + strings.ToLower(user.Username)
	if wait, reserved := s.tryBeginAttempt(reverifySessKey, reverifyUserKey, now); wait > 0 || !reserved {
		if wait > 0 {
			return fmt.Errorf("%w (%d 秒后重试)", ErrRateLimited, int(wait.Seconds())+1)
		}
		return fmt.Errorf("%w (并发验证请求过多)", ErrRateLimited)
	}
	defer s.endAttempt(reverifySessKey, reverifyUserKey)

	verified := false
	if password != "" {
		if ok, err := s.verifyPasswordBounded(ctx, password, user.PasswordHash); err == nil && ok {
			verified = true
		}
	}
	if !verified && totpCode != "" && user.TOTPEnabled {
		if ok, _, err := s.verifyUserMFA(ctx, user, totpCode, now); err == nil && ok {
			verified = true
		}
	}
	if !verified {
		sessFails := s.recordFailureKeys(now, reverifySessKey, reverifyUserKey)
		_ = s.store.WriteAudit(ctx, user.Username, clientIP, "auth.reverify", "panel", "failed", "")
		// Revoke hijacked session after repeated failed step-up attempts to block TOTP/password brute-forcing.
		if sessFails >= 8 {
			_ = s.store.DeleteSessionByID(ctx, user.ID, sessionID)
			return ErrUnauthorized
		}
		return errors.New("二次验证失败：密码或双因素验证码不正确")
	}

	s.clearFailureKeys(reverifySessKey, reverifyUserKey)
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
	// API-key requests must rely strictly on signed claims.Reverified (granted only to full "*" keys).
	if strings.HasPrefix(sessionID, "apikey:") {
		return false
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

func (s *Service) tryBeginAttempt(keyA, keyB string, now time.Time) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	keys := []string{keyA, keyB}
	var maxWait time.Duration
	for _, key := range keys {
		b, ok := s.buckets[key]
		if !ok {
			continue
		}
		if b.inFlight == 0 && !b.lastFail.IsZero() && now.Sub(b.lastFail) > BackoffResetWindow {
			delete(s.buckets, key)
			continue
		}
		if now.Before(b.lockedTil) {
			if rem := b.lockedTil.Sub(now); rem > maxWait {
				maxWait = rem
			}
		}
	}
	if maxWait > 0 {
		return maxWait, false
	}
	// Limit concurrent in-flight attempts per bucket to prevent race-bypassing exponential backoff.
	for _, key := range keys {
		if b, ok := s.buckets[key]; ok && b.inFlight >= 2 {
			return 0, false
		}
	}
	for _, key := range keys {
		b, ok := s.buckets[key]
		if !ok {
			b = &loginBucket{}
			s.buckets[key] = b
		}
		b.inFlight++
	}
	return 0, true
}

func (s *Service) endAttempt(keyA, keyB string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range []string{keyA, keyB} {
		if b, ok := s.buckets[key]; ok && b.inFlight > 0 {
			b.inFlight--
		}
	}
}

func (s *Service) recordFailure(ip, username string, now time.Time) {
	s.recordFailureKeys(now, "ip:"+ip, "user:"+strings.ToLower(username))
}

func (s *Service) recordFailureKeys(now time.Time, keys ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.buckets) > 4096 {
		for k, b := range s.buckets {
			if b.inFlight == 0 && now.Sub(b.lastFail) > BackoffResetWindow {
				delete(s.buckets, k)
			}
		}
	}
	firstFailures := 0
	for i, key := range keys {
		b, ok := s.buckets[key]
		if !ok {
			b = &loginBucket{}
			s.buckets[key] = b
		}
		b.failures++
		b.lastFail = now
		if i == 0 {
			firstFailures = b.failures
		}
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
	return firstFailures
}

func (s *Service) clearFailures(ip, username string) {
	s.clearFailureKeys("ip:"+ip, "user:"+strings.ToLower(username))
}

func (s *Service) clearFailureKeys(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		if b, ok := s.buckets[key]; ok {
			b.failures = 0
			b.lockedTil = time.Time{}
			if b.inFlight == 0 {
				delete(s.buckets, key)
			}
		}
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
