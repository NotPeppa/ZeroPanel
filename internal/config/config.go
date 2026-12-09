package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

const (
	DefaultConfigPath = "/etc/zeropanel/config.toml"
	DefaultPort       = 9800
	DefaultEntryLen   = 10
)

var entryPattern = regexp.MustCompile(`^/[a-zA-Z0-9_-]{4,64}$`)

type Config struct {
	Server ServerConfig `toml:"server"`
	Paths  PathsConfig  `toml:"paths"`
	Log    LogConfig    `toml:"log"`
	Node   NodeConfig   `toml:"node"`
}

type ServerConfig struct {
	Listen             string `toml:"listen"`
	Port               int    `toml:"port"`
	Entry              string `toml:"entry"`
	TLSMode            string `toml:"tls_mode"` // self-signed | acme | custom | off
	Domain             string `toml:"domain"`
	TrustLoopbackProxy bool   `toml:"trust_loopback_proxy,omitempty"`
}

type PathsConfig struct {
	DataDir string `toml:"data_dir"`
	LogDir  string `toml:"log_dir"`
	RunDir  string `toml:"run_dir"`
}

type LogConfig struct {
	Level     string `toml:"level"`
	MaxSizeMB int    `toml:"max_size_mb"`
	MaxFiles  int    `toml:"max_files"`
}

type NodeConfig struct {
	Role                  string `toml:"role"` // standalone | master | agent
	SafeMode              bool   `toml:"safe_mode"`
	ID                    string `toml:"id,omitempty"`
	MasterURL             string `toml:"master_url,omitempty"`
	MasterInsecureTLS     bool   `toml:"master_insecure_tls,omitempty"`
	MasterCertFingerprint string `toml:"master_cert_fingerprint,omitempty"`
}

func Default() (*Config, error) {
	entry, err := GenerateRandomEntry(DefaultEntryLen)
	if err != nil {
		return nil, err
	}
	return &Config{
		Server: ServerConfig{
			Listen:  "0.0.0.0",
			Port:    DefaultPort,
			Entry:   entry,
			TLSMode: "self-signed",
			Domain:  "",
		},
		Paths: PathsConfig{
			DataDir: "/var/lib/zeropanel",
			LogDir:  "/var/log/zeropanel",
			RunDir:  "/run/zeropanel",
		},
		Log: LogConfig{
			Level:     "info",
			MaxSizeMB: 20,
			MaxFiles:  5,
		},
		Node: NodeConfig{
			Role:     "standalone",
			SafeMode: false,
		},
	}, nil
}

func ResolvePath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("ZP_CONFIG"); env != "" {
		return env
	}
	return DefaultConfigPath
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &Config{
		Server: ServerConfig{
			Listen:  "0.0.0.0",
			Port:    DefaultPort,
			TLSMode: "self-signed",
		},
		Paths: PathsConfig{
			DataDir: "/var/lib/zeropanel",
			LogDir:  "/var/log/zeropanel",
			RunDir:  "/run/zeropanel",
		},
		Log: LogConfig{
			Level:     "info",
			MaxSizeMB: 20,
			MaxFiles:  5,
		},
		Node: NodeConfig{
			Role: "standalone",
		},
	}
	if err := toml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Save(path string) error {
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	raw, err := toml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o640); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

func (c *Config) Normalize() {
	c.Server.Entry = NormalizeEntry(c.Server.Entry)
	if c.Paths.RunDir == "" {
		c.Paths.RunDir = "/run/zeropanel"
	}
	if c.Log.MaxSizeMB <= 0 {
		c.Log.MaxSizeMB = 20
	}
	if c.Log.MaxFiles <= 0 {
		c.Log.MaxFiles = 5
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
}

func NormalizeEntry(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	if !strings.HasPrefix(entry, "/") {
		entry = "/" + entry
	}
	if len(entry) > 1 {
		entry = strings.TrimRight(entry, "/")
	}
	return entry
}

func (c *Config) Validate() error {
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("invalid server.port %d: must be between 1 and 65535", c.Server.Port)
	}
	if c.Server.Listen == "" {
		return errors.New("server.listen cannot be empty")
	}
	if ip := net.ParseIP(c.Server.Listen); ip == nil && c.Server.Listen != "localhost" {
		return fmt.Errorf("invalid server.listen %q: must be an IP address", c.Server.Listen)
	}
	if !entryPattern.MatchString(c.Server.Entry) {
		return fmt.Errorf("invalid server.entry %q: must match %s (4-64 alphanumeric, '-' or '_' chars)", c.Server.Entry, entryPattern.String())
	}
	switch c.Server.TLSMode {
	case "self-signed", "acme", "custom", "off":
	default:
		return fmt.Errorf("invalid server.tls_mode %q", c.Server.TLSMode)
	}
	switch c.Node.Role {
	case "standalone", "master", "agent":
	default:
		return fmt.Errorf("invalid node.role %q", c.Node.Role)
	}
	if c.Paths.DataDir == "" || c.Paths.LogDir == "" || c.Paths.RunDir == "" {
		return errors.New("paths.data_dir, paths.log_dir, and paths.run_dir must be set")
	}
	return nil
}

func (c *Config) EffectiveListen() string {
	if c.Node.SafeMode {
		return "127.0.0.1"
	}
	return c.Server.Listen
}

func (c *Config) ListenAddr() string {
	return net.JoinHostPort(c.EffectiveListen(), fmt.Sprintf("%d", c.Server.Port))
}

func (c *Config) Scheme() string {
	if c.Server.TLSMode == "off" {
		return "http"
	}
	return "https"
}

// OriginURL returns `scheme://host:port` WITHOUT the admin Web safety entry prefix,
// used for decoupled Agent node enrollment and reverse-tunnel URLs so sub-nodes never learn the admin entry.
func (c *Config) OriginURL(hostHint string) string {
	host := c.Server.Domain
	if c.Node.SafeMode {
		host = "127.0.0.1"
	} else if host == "" {
		if hostHint != "" {
			host = hostHint
		} else if c.Server.Listen != "0.0.0.0" && c.Server.Listen != "::" {
			host = c.Server.Listen
		} else {
			host = DetectPrimaryIP()
		}
	}
	return fmt.Sprintf("%s://%s:%d", c.Scheme(), host, c.Server.Port)
}

func (c *Config) AccessURL(hostHint string) string {
	return c.OriginURL(hostHint) + c.Server.Entry
}

func (c *Config) DBPath() string {
	return filepath.Join(c.Paths.DataDir, "panel.db")
}

func (c *Config) SecretKeyPath() string {
	return filepath.Join(c.Paths.DataDir, "secret.key")
}

func (c *Config) IdentityKeyPath() string {
	return filepath.Join(c.Paths.DataDir, "identity.key")
}

func (c *Config) TLSDir() string {
	return filepath.Join(c.Paths.DataDir, "tls")
}

func (c *Config) TLSCertPath() string {
	return filepath.Join(c.TLSDir(), "server.crt")
}

func (c *Config) TLSKeyPath() string {
	return filepath.Join(c.TLSDir(), "server.key")
}

func (c *Config) ClusterCACertPath() string {
	return filepath.Join(c.TLSDir(), "cluster_ca.crt")
}

func (c *Config) ClusterCAKeyPath() string {
	return filepath.Join(c.Paths.DataDir, "cluster_ca.key")
}

func (c *Config) AgentCertPath() string {
	return filepath.Join(c.TLSDir(), "agent.crt")
}

func (c *Config) AgentKeyPath() string {
	return filepath.Join(c.TLSDir(), "agent.key")
}

func (c *Config) MasterCACertPath() string {
	return filepath.Join(c.TLSDir(), "master_ca.crt")
}

func (c *Config) MasterIdentityPubPath() string {
	return filepath.Join(c.Paths.DataDir, "master_identity.pub")
}

func (c *Config) CoreSocketPath() string {
	return filepath.Join(c.Paths.RunDir, "core.sock")
}

func (c *Config) PanelLogPath() string {
	return filepath.Join(c.Paths.LogDir, "panel.log")
}

func GenerateRandomEntry(length int) (string, error) {
	if length < 8 {
		length = DefaultEntryLen
	}
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, length)
	max := big.NewInt(int64(len(alphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[n.Int64()]
	}
	return "/" + string(b), nil
}

func DetectPrimaryIP() string {
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() {
					continue
				}
				if ip4 := ip.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}
