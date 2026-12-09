package ipc

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type claimsCtxKey struct{}

func WithClaims(ctx context.Context, c *IdentityClaims) context.Context {
	return context.WithValue(ctx, claimsCtxKey{}, c)
}

func ClaimsFromContext(ctx context.Context) (*IdentityClaims, bool) {
	c, ok := ctx.Value(claimsCtxKey{}).(*IdentityClaims)
	return c, ok
}

const (
	IdentityTokenTTL       = 30 * time.Second
	HeaderIdentityToken    = "X-ZP-Identity-Token"
	HeaderInternalMCPToken = "X-ZP-Internal-MCP-Token"
	HeaderRequestID        = "X-ZP-Request-ID"
	HeaderPeerRole         = "X-ZP-Peer"
)

var (
	ErrInvalidToken  = errors.New("invalid identity token")
	ErrExpiredToken  = errors.New("expired identity token")
	ErrReplayedToken = errors.New("replayed identity token")
	ErrScopeMismatch = errors.New("identity token binding mismatch")
)

type IdentityClaims struct {
	RequestID  string   `json:"jti"`
	NodeID     string   `json:"node"`
	UserID     int64    `json:"uid"`
	Username   string   `json:"sub"`
	SessionID  string   `json:"sid"`
	Scopes     []string `json:"scp,omitempty"`
	Reverified bool     `json:"rev,omitempty"`
	Method     string   `json:"mth"`
	Path       string   `json:"pth"`
	ClientIP   string   `json:"ip"`
	IssuedAt   int64    `json:"iat"`
	ExpiresAt  int64    `json:"exp"`
}

// IsAPIKey reports whether the identity claims originated from an API Key.
func (c *IdentityClaims) IsAPIKey() bool {
	return c != nil && strings.HasPrefix(c.SessionID, "apikey:")
}

// HasScope reports whether the identity claims carry the given scope (or wildcard "*").
func (c *IdentityClaims) HasScope(target string) bool {
	if c == nil {
		return false
	}
	for _, sc := range c.Scopes {
		if sc == "*" || sc == target {
			return true
		}
	}
	return false
}

// IsRestrictedAPIKey reports whether the caller is an API key without full "*" admin privileges.
func (c *IdentityClaims) IsRestrictedAPIKey() bool {
	if !c.IsAPIKey() {
		return false
	}
	for _, sc := range c.Scopes {
		if sc == "*" {
			return false
		}
	}
	return true
}

// IsReadOnlyAPIKey reports whether the caller is a read-only API key (e.g. mcp:read without mcp:ops or "*").
func (c *IdentityClaims) IsReadOnlyAPIKey() bool {
	if !c.IsRestrictedAPIKey() {
		return false
	}
	return !c.HasScope("mcp:ops")
}

type TokenIssuer struct {
	priv ed25519.PrivateKey
}

func NewTokenIssuer(priv ed25519.PrivateKey) *TokenIssuer {
	return &TokenIssuer{priv: priv}
}

func (ti *TokenIssuer) PublicKey() ed25519.PublicKey {
	return ti.priv.Public().(ed25519.PublicKey)
}

// SignMessage signs an arbitrary domain-separated message with Master's Ed25519 identity key.
func (ti *TokenIssuer) SignMessage(msg []byte) []byte {
	return ed25519.Sign(ti.priv, msg)
}

func (ti *TokenIssuer) Issue(claims IdentityClaims, now time.Time) (string, error) {
	if claims.RequestID == "" || claims.NodeID == "" || claims.Username == "" {
		return "", errors.New("missing required identity claims")
	}
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(IdentityTokenTTL).Unix()

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(ti.priv, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

type TokenVerifier struct {
	mu        sync.Mutex
	pub       ed25519.PublicKey
	masterPub ed25519.PublicKey
	localNode string
	seen      map[string]int64 // request_id -> exp unix timestamp
}

func NewTokenVerifier(pub ed25519.PublicKey, localNode string) *TokenVerifier {
	if localNode == "" {
		localNode = "local"
	}
	return &TokenVerifier{
		pub:       pub,
		localNode: localNode,
		seen:      make(map[string]int64),
	}
}

func (tv *TokenVerifier) SetMasterTrust(masterPub ed25519.PublicKey, nodeID string) {
	tv.mu.Lock()
	defer tv.mu.Unlock()
	tv.masterPub = masterPub
	if nodeID != "" {
		tv.localNode = nodeID
	} else {
		tv.localNode = "local"
	}
}

// Verify checks Ed25519 signature (local Core or trusted Master Core), 30s TTL, node/method/path binding, and single-use anti-replay (§5.2 & §15.3).
func (tv *TokenVerifier) Verify(tokenStr, expectedMethod, expectedPath string, now time.Time) (*IdentityClaims, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 2 {
		return nil, ErrInvalidToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalidToken
	}

	tv.mu.Lock()
	localPub := tv.pub
	masterPub := tv.masterPub
	localNode := tv.localNode
	tv.mu.Unlock()

	sigOK := len(localPub) == ed25519.PublicKeySize && ed25519.Verify(localPub, payload, sig)
	if !sigOK && len(masterPub) == ed25519.PublicKeySize {
		sigOK = ed25519.Verify(masterPub, payload, sig)
	}
	if !sigOK {
		return nil, ErrInvalidToken
	}

	var claims IdentityClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, ErrInvalidToken
	}
	nowUnix := now.Unix()
	if nowUnix > claims.ExpiresAt {
		return nil, ErrExpiredToken
	}
	if claims.RequestID == "" {
		return nil, ErrInvalidToken
	}
	if claims.NodeID != localNode && claims.NodeID != "local" {
		return nil, fmt.Errorf("%w: node=%s", ErrScopeMismatch, claims.NodeID)
	}
	if expectedMethod != "" && !strings.EqualFold(claims.Method, expectedMethod) {
		return nil, fmt.Errorf("%w: method=%s", ErrScopeMismatch, claims.Method)
	}
	if expectedPath != "" && !pathsMatchForNode(claims.Path, expectedPath, localNode) {
		return nil, fmt.Errorf("%w: path=%s", ErrScopeMismatch, claims.Path)
	}

	tv.mu.Lock()
	defer tv.mu.Unlock()
	if len(tv.seen) > 4096 {
		for k, exp := range tv.seen {
			if exp < nowUnix-60 {
				delete(tv.seen, k)
			}
		}
	}
	if _, exists := tv.seen[claims.RequestID]; exists {
		return nil, ErrReplayedToken
	}
	tv.seen[claims.RequestID] = claims.ExpiresAt
	return &claims, nil
}

func pathsMatchForNode(claimedPath, expectedPath, localNode string) bool {
	if claimedPath == expectedPath {
		return true
	}
	// §15.3 Step 4: Master issues token for /api/v1/nodes/<nodeID>/..., Agent Gateway rewrites to /api/v1/nodes/local/...
	if localNode != "" && localNode != "local" {
		nodePrefix := "/api/v1/nodes/" + localNode + "/"
		localPrefix := "/api/v1/nodes/local/"
		if strings.HasPrefix(claimedPath, nodePrefix) {
			rewritten := localPrefix + strings.TrimPrefix(claimedPath, nodePrefix)
			return rewritten == expectedPath
		}
	}
	return false
}
