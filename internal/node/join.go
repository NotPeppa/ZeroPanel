package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

type EnrollRequest struct {
	Token           string `json:"token"`
	CSRPEM          string `json:"csr_pem"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Version         string `json:"version"`
	ProtocolVersion int    `json:"protocol_version"`
}

type EnrollResponse struct {
	NodeID               string `json:"node_id"`
	ClientCertPEM        string `json:"client_cert_pem"`
	CACertPEM            string `json:"ca_cert_pem"`
	MasterIdentityPubB64 string `json:"master_identity_pub_b64"`
	ProtocolVersion      int    `json:"protocol_version"`
	StripEntryFromURL    bool   `json:"strip_entry_from_url,omitempty"`
}

// JoinMaster enrolls the current server into a Master node via CSR + 15m single-use token (§15.2).
func JoinMaster(ctx context.Context, cfgPath, masterURL, token string, insecureTLS bool, plat system.Platform, httpCli *http.Client) (*EnrollResponse, error) {
	return JoinMasterWithFingerprint(ctx, cfgPath, masterURL, token, insecureTLS, "", plat, httpCli)
}

// JoinMasterWithFingerprint enrolls the current server into a Master node, pinning Master's leaf TLS SHA-256 fingerprint when provided (or via TOFU on --insecure).
func JoinMasterWithFingerprint(ctx context.Context, cfgPath, masterURL, token string, insecureTLS bool, certFingerprint string, plat system.Platform, httpCli *http.Client) (*EnrollResponse, error) {
	cfgPath = config.ResolvePath(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}

	masterURL = strings.TrimRight(strings.TrimSpace(masterURL), "/")
	token = strings.TrimSpace(token)
	if masterURL == "" || token == "" {
		return nil, errors.New("master URL 和接入 token 不能为空")
	}
	if !strings.HasPrefix(masterURL, "http://") && !strings.HasPrefix(masterURL, "https://") {
		return nil, errors.New("master URL 必须包含协议与端口（如 https://1.2.3.4:9800）")
	}

	var pinnedFP string
	if strings.TrimSpace(certFingerprint) != "" {
		norm, err := NormalizeCertFingerprint(certFingerprint)
		if err != nil {
			return nil, err
		}
		pinnedFP = norm
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "agent-node"
	}
	csrPEM, keyPEM, err := GenerateAgentCSR(host)
	if err != nil {
		return nil, err
	}

	osSummary := ""
	arch := ""
	if plat != nil {
		info := plat.Info()
		osSummary = info.PrettyName
		if osSummary == "" {
			osSummary = info.Distro + " " + info.Version
		}
		arch = info.Arch
	}

	reqPayload, _ := json.Marshal(EnrollRequest{
		Token:           token,
		CSRPEM:          string(csrPEM),
		Hostname:        host,
		OS:              osSummary,
		Arch:            arch,
		Version:         version.Short(),
		ProtocolVersion: ProtocolVersion,
	})

	if httpCli == nil {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
		if pinnedFP != "" {
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyPeerCertificate = VerifyPinnedCertFingerprint(pinnedFP)
		} else {
			tlsCfg.InsecureSkipVerify = insecureTLS
		}
		httpCli = &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	enrollURL := masterURL + "/api/v1/nodes/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollURL, bytes.NewReader(reqPayload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderEnrollToken, token)

	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 Master 节点接入接口失败: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		var errEnv struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(bodyBytes, &errEnv) == nil && errEnv.Error.Message != "" {
			return nil, errors.New(errEnv.Error.Message)
		}
		return nil, fmt.Errorf("接入 Master 失败 (HTTP %d)", resp.StatusCode)
	}

	var enrollRes EnrollResponse
	if err := json.Unmarshal(bodyBytes, &enrollRes); err != nil {
		return nil, fmt.Errorf("解析接入响应失败: %w", err)
	}
	pubRaw, err := base64.StdEncoding.DecodeString(enrollRes.MasterIdentityPubB64)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return nil, errors.New("Master 返回的身份公钥无效")
	}

	// If joined with --insecure (without explicit --fingerprint), pin the observed leaf TLS cert (TOFU)
	// so subsequent tunnel reconnects cannot be MITM'd.
	if pinnedFP == "" && insecureTLS && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		pinnedFP = CertDERFingerprintHex(resp.TLS.PeerCertificates[0].Raw)
	}

	if err := os.MkdirAll(cfg.TLSDir(), 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.MasterIdentityPubPath()), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.AgentKeyPath(), keyPEM, 0o640); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.AgentCertPath(), []byte(enrollRes.ClientCertPEM), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.MasterCACertPath(), []byte(enrollRes.CACertPEM), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfg.MasterIdentityPubPath(), []byte(enrollRes.MasterIdentityPubB64), 0o600); err != nil {
		return nil, err
	}

	persistedMasterURL := masterURL
	if enrollRes.StripEntryFromURL {
		persistedMasterURL = stripLastURLPathSegment(masterURL)
	}

	cfg.Node.Role = "agent"
	cfg.Node.ID = enrollRes.NodeID
	cfg.Node.MasterURL = persistedMasterURL
	if pinnedFP != "" {
		cfg.Node.MasterCertFingerprint = pinnedFP
		cfg.Node.MasterInsecureTLS = false
	} else {
		cfg.Node.MasterCertFingerprint = ""
		cfg.Node.MasterInsecureTLS = insecureTLS
	}
	if err := cfg.Save(cfgPath); err != nil {
		return nil, err
	}

	return &enrollRes, nil
}

// LeaveMaster detaches an Agent node and restores it to standalone role (§15.4).
func LeaveMaster(cfgPath string) error {
	cfgPath = config.ResolvePath(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	_ = os.Remove(cfg.AgentCertPath())
	_ = os.Remove(cfg.AgentKeyPath())
	_ = os.Remove(cfg.MasterCACertPath())
	_ = os.Remove(cfg.MasterIdentityPubPath())

	cfg.Node.Role = "standalone"
	cfg.Node.ID = ""
	cfg.Node.MasterURL = ""
	cfg.Node.MasterInsecureTLS = false
	cfg.Node.MasterCertFingerprint = ""
	return cfg.Save(cfgPath)
}

func LoadSavedMasterIdentityPub(cfg *config.Config) ed25519.PublicKey {
	if cfg == nil {
		return nil
	}
	raw, err := os.ReadFile(cfg.MasterIdentityPubPath())
	if err != nil {
		return nil
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(pub)
}

func stripLastURLPathSegment(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	trimmed := strings.TrimRight(u.Path, "/")
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		u.Path = trimmed[:idx]
	} else {
		u.Path = ""
	}
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/")
}
