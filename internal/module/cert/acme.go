package cert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
)

const (
	LetsEncryptProdURL    = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type acmeUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

type CertMetadata struct {
	Domains   []string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
}

// ParseAndValidatePair validates a PEM certificate chain + private key and extracts leaf metadata.
func ParseAndValidatePair(certPEM, keyPEM []byte) (*CertMetadata, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("证书与私钥不匹配或 PEM 格式无效: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("未解析到有效证书内容")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("解析 X.509 证书失败: %w", err)
	}

	seen := make(map[string]bool)
	var domains []string
	for _, d := range leaf.DNSNames {
		d = strings.TrimSpace(d)
		if d != "" && !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = append(domains, leaf.Subject.CommonName)
	}

	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if issuer == "" {
		issuer = "Custom"
	}

	return &CertMetadata{
		Domains:   domains,
		Issuer:    issuer,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

// GenerateSelfSignedPair creates a 1-year ECDSA P-256 certificate & private key for the requested domains.
func GenerateSelfSignedPair(domains []string) (certPEM, keyPEM []byte, meta *CertMetadata, err error) {
	if len(domains) == 0 {
		return nil, nil, nil, errors.New("请至少提供一个域名")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return nil, nil, nil, err
	}

	now := time.Now()
	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.AddDate(1, 0, 0)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"ZeroPanel Self-Signed"},
			CommonName:   domains[0],
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              domains,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	return certPEM, keyPEM, &CertMetadata{
		Domains:   domains,
		Issuer:    "ZeroPanel Self-Signed",
		NotBefore: notBefore,
		NotAfter:  notAfter,
	}, nil
}

type ACMERequest struct {
	Domains       []string
	Email         string
	DirectoryURL  string
	ChallengeType string // "http-01" | "dns-01"
	ACMEWebroot   string
	DNSProvider   string
	DNSCredsJSON  []byte
	AccountKeyPEM []byte // Optional existing account key for renewals
}

// ObtainACMECert issues a certificate using lego/v4 over HTTP-01 webroot or DNS-01.
func ObtainACMECert(req ACMERequest) (certPEM, keyPEM, acctKeyPEM []byte, meta *CertMetadata, err error) {
	if len(req.Domains) == 0 {
		return nil, nil, nil, nil, errors.New("域名列表不能为空")
	}
	if strings.TrimSpace(req.Email) == "" {
		return nil, nil, nil, nil, errors.New("申请 ACME 证书需要提供邮箱地址")
	}
	dirURL := strings.TrimSpace(req.DirectoryURL)
	if dirURL == "" {
		dirURL = LetsEncryptProdURL
	}

	var acctPriv crypto.PrivateKey
	if len(req.AccountKeyPEM) > 0 {
		block, _ := pem.Decode(req.AccountKeyPEM)
		if block != nil {
			if k, pErr := x509.ParseECPrivateKey(block.Bytes); pErr == nil {
				acctPriv = k
				acctKeyPEM = req.AccountKeyPEM
			}
		}
	}
	if acctPriv == nil {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(ecKey)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		acctKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		acctPriv = ecKey
	}

	u := &acmeUser{
		Email: strings.TrimSpace(req.Email),
		key:   acctPriv,
	}

	legoCfg := lego.NewConfig(u)
	legoCfg.CADirURL = dirURL
	legoCfg.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("初始化 ACME 客户端失败: %w", err)
	}

	switch req.ChallengeType {
	case "http-01", "":
		if req.ACMEWebroot == "" {
			return nil, nil, nil, nil, errors.New("未配置 acme-webroot 路径")
		}
		if err := client.Challenge.SetHTTP01Provider(newWebrootProvider(req.ACMEWebroot)); err != nil {
			return nil, nil, nil, nil, err
		}
	case "dns-01":
		prov, err := buildDNSProvider(req.DNSProvider, req.DNSCredsJSON)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if err := client.Challenge.SetDNS01Provider(prov); err != nil {
			return nil, nil, nil, nil, err
		}
	default:
		return nil, nil, nil, nil, fmt.Errorf("不支持的验证方式 %q", req.ChallengeType)
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("注册 ACME 账户失败: %w", err)
	}
	u.Registration = reg

	obtained, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: req.Domains,
		Bundle:  true,
	})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ACME 证书签发失败: %w", err)
	}

	meta, err = ParseAndValidatePair(obtained.Certificate, obtained.PrivateKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return obtained.Certificate, obtained.PrivateKey, acctKeyPEM, meta, nil
}

func SaveCertFiles(certsBaseDir string, certID int64, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	dir := filepath.Join(certsBaseDir, fmt.Sprintf("%d", certID))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", err
	}
	certPath = filepath.Join(dir, "fullchain.pem")
	keyPath = filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath+".tmp", certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath+".tmp", keyPEM, 0o600); err != nil {
		_ = os.Remove(certPath + ".tmp")
		return "", "", err
	}
	if err := os.Rename(certPath+".tmp", certPath); err != nil {
		return "", "", err
	}
	if err := os.Rename(keyPath+".tmp", keyPath); err != nil {
		return "", "", err
	}
	// Allow unprivileged Caddy (running as group `caddy`) to read site TLS private keys
	// while keeping keys inaccessible to site users and all other local accounts.
	if os.Geteuid() == 0 {
		if g, err := osuser.LookupGroup("caddy"); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil && gid > 0 {
				_ = os.Chown(certsBaseDir, 0, gid)
				_ = os.Chmod(certsBaseDir, 0o750)
				_ = os.Chown(dir, 0, gid)
				_ = os.Chmod(dir, 0o750)
				_ = os.Chown(keyPath, 0, gid)
				_ = os.Chmod(keyPath, 0o640)
			}
		}
	}
	return certPath, keyPath, nil
}

// RenewExpiringCertificates runs standalone (`zp cert-renew` via system cron, §9.1) and renews ACME certs < 30 days from expiry.
func RenewExpiringCertificates(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	sealBox *security.SealBox,
	reloadWebServer func() error,
) (renewedCount int, err error) {
	ids, err := RenewExpiringCertificatesWithIDs(ctx, cfg, st, sealBox, reloadWebServer)
	return len(ids), err
}

// RenewExpiringCertificatesWithIDs renews ACME certs < 30 days from expiry and returns the IDs of renewed certificates.
func RenewExpiringCertificatesWithIDs(
	ctx context.Context,
	cfg *config.Config,
	st *store.Store,
	sealBox *security.SealBox,
	reloadWebServer func() error,
) (renewedIDs []int64, err error) {
	list, err := st.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	acmeWebroot := filepath.Join(cfg.Paths.DataDir, "acme-webroot")
	certsBaseDir := filepath.Join(cfg.Paths.DataDir, "certs")

	for _, c := range list {
		if c.Source != "acme" || !c.AutoRenew {
			continue
		}
		if time.Until(c.NotAfter) > 30*24*time.Hour {
			continue
		}
		if rErr := RenewSingleCertificate(ctx, st, sealBox, &c, acmeWebroot, certsBaseDir); rErr != nil {
			c.LastRenewStatus = "failed"
			c.LastRenewError = rErr.Error()
			_ = st.UpdateCertificateFilesAndValidity(ctx, &c)
			eng := notify.NewEngine(st, sealBox, notify.Hooks{})
			if eng.LoadPolicy(ctx).CertRenewFailEnabled {
				_, _ = eng.Emit(ctx, notify.Message{
					EventKey: fmt.Sprintf("cert.renew_fail.%d", c.ID),
					Category: "cert",
					Severity: "critical",
					Title:    fmt.Sprintf("SSL 证书自动续期失败 (%s)", c.Name),
					Body:     fmt.Sprintf("证书「%s」(%s) 自动续期失败: %v", c.Name, strings.Join(c.Domains, ", "), rErr),
				}, false)
			}
			continue
		}
		renewedIDs = append(renewedIDs, c.ID)
	}
	if len(renewedIDs) > 0 && reloadWebServer != nil {
		_ = reloadWebServer()
	}
	return renewedIDs, nil
}

func RenewSingleCertificate(
	ctx context.Context,
	st *store.Store,
	sealBox *security.SealBox,
	c *store.Certificate,
	acmeWebroot, certsBaseDir string,
) error {
	var acctKeyPEM []byte
	if c.AcctKeyEnc != "" && sealBox != nil {
		acctKeyPEM, _ = sealBox.Decrypt("acme_acct", c.AcctKeyEnc)
	}

	var dnsProv string
	var dnsCreds []byte
	if c.ChallengeType == "dns-01" && c.DNSAccountID > 0 {
		acc, err := st.GetDNSAccount(ctx, c.DNSAccountID)
		if err != nil {
			return fmt.Errorf("未找到关联的 DNS 账户 #%d", c.DNSAccountID)
		}
		dnsProv = acc.Provider
		if sealBox != nil {
			dnsCreds, err = sealBox.Decrypt("dns_cred", acc.CredentialsEnc)
			if err != nil {
				return fmt.Errorf("解密 DNS 凭据失败: %w", err)
			}
		}
	}

	certPEM, keyPEM, _, meta, err := ObtainACMECert(ACMERequest{
		Domains:       c.Domains,
		Email:         c.ACMEEmail,
		DirectoryURL:  c.ACMEDirectory,
		ChallengeType: c.ChallengeType,
		ACMEWebroot:   acmeWebroot,
		DNSProvider:   dnsProv,
		DNSCredsJSON:  dnsCreds,
		AccountKeyPEM: acctKeyPEM,
	})
	if err != nil {
		return err
	}

	certPath, keyPath, err := SaveCertFiles(certsBaseDir, c.ID, certPEM, keyPEM)
	if err != nil {
		return err
	}
	c.CertPath = certPath
	c.KeyPath = keyPath
	c.Issuer = meta.Issuer
	c.NotBefore = meta.NotBefore
	c.NotAfter = meta.NotAfter
	c.LastRenewStatus = "success"
	c.LastRenewError = ""
	return st.UpdateCertificateFilesAndValidity(ctx, c)
}
