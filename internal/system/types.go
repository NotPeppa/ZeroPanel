package system

import (
	"context"
	"fmt"
	"io"
)

type TrustLevel string

const (
	TrustL1Distro    TrustLevel = "L1" // Distribution official repository
	TrustL2Vendor    TrustLevel = "L2" // Upstream software vendor official repo/binary
	TrustL3Community TrustLevel = "L3" // Community third-party repo (requires explicit consent)
)

type OSInfo struct {
	OS                string `json:"os"`
	Distro            string `json:"distro"`
	Family            string `json:"family"` // rhel | alpine | debian | darwin | unknown
	Version           string `json:"version"`
	MajorVersion      int    `json:"major_version"`
	PrettyName        string `json:"pretty_name"`
	Arch              string `json:"arch"`
	InitSystem        string `json:"init_system"` // systemd | openrc | none
	Supported         bool   `json:"supported"`
	UnsupportedReason string `json:"unsupported_reason,omitempty"`
}

func (i OSInfo) Summary() string {
	name := i.PrettyName
	if name == "" {
		name = fmt.Sprintf("%s %s", i.Distro, i.Version)
	}
	initName := i.InitSystem
	if initName == "" {
		initName = "none"
	}
	return fmt.Sprintf("%s (%s)", name, initName)
}

type Platform interface {
	Info() OSInfo
	Pkg() PkgManager
	Service() ServiceManager
	Firewall() Firewall
	MAC() MAC
	Cron() CronBackend
	Users() UserManager
}

type ServiceSpec struct {
	Name             string
	Description      string
	Binary           string
	Args             []string
	User             string
	Group            string
	WorkingDir       string
	RuntimeDirectory string
	EnvFile          string
	LogPath          string
}

type ServiceStatus struct {
	Origin  string `json:"origin,omitempty"`
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Enabled bool   `json:"enabled"`
	Summary string `json:"summary"`
}

type ServiceManager interface {
	Name() string
	Install(unit ServiceSpec) error
	Uninstall(name string) error
	Start(name string) error
	Stop(name string) error
	Restart(name string) error
	Reload(name string) error
	Enable(name string) error
	Disable(name string) error
	Status(name string) (ServiceStatus, error)
	List() ([]ServiceStatus, error)
	Logs(name string, lines int) (string, error)
}

type PkgInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type RepoSpec struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Family         string     `json:"family"` // rhel | debian | alpine | all
	Maintainer     string     `json:"maintainer"`
	Purpose        string     `json:"purpose"`
	Trust          TrustLevel `json:"trust"`
	GPGURL         string     `json:"gpg_url"`
	GPGFingerprint string     `json:"gpg_fingerprint"`
}

type PkgManager interface {
	Name() string
	Install(ctx context.Context, pkgs []string, out io.Writer) error
	Remove(ctx context.Context, pkgs []string, out io.Writer) error
	IsInstalled(pkg string) (bool, string, error)
	Available(pattern string) ([]PkgInfo, error)
	EnableRepo(repo RepoSpec) error
}

type FirewallRuleSpec struct {
	RuleType  string // "port" | "ip"
	Action    string // "allow" | "drop"
	Proto     string // "tcp" | "udp" | "tcp+udp"
	PortRange string // e.g. "80" or "8000-8010"
	SourceIP  string // IP or CIDR
}

type FirewallCandidate struct {
	ID          string `json:"id"`          // "ufw" | "firewalld" | "nftables" | "iptables"
	Name        string `json:"name"`        // Display name
	Package     string `json:"package"`     // System package name
	Description string `json:"description"` // Summary for admin selection
	Recommended bool   `json:"recommended"` // Distro suggestion (never forced)
	Supported   bool   `json:"supported"`   // Installable on current OS/distro
	Installed   bool   `json:"installed"`   // Binary present on host
	Active      bool   `json:"active"`      // Currently active backend
}

type Firewall interface {
	Name() string
	AllowPort(port int, proto string) error
	RemovePort(port int, proto string) error
	ApplyRule(rule FirewallRuleSpec) error
	RemoveRule(rule FirewallRuleSpec) error
}

// FirewallMutable is implemented by host Platform instances that support runtime firewall switching without daemon restart.
type FirewallMutable interface {
	SetFirewall(fw Firewall)
}

type MAC interface {
	Name() string
	Mode() string
	Enforcing() bool
	AllowHTTPPort(port int) error
	AllowPort(port int, proto, selinuxType string) error
	SetFileContext(targetPath, selinuxType string, recursive bool) error
	SetBoolean(name string, on bool) error
	GetBooleans(names []string) map[string]bool
}

type CronEntry struct {
	ID       int64
	Schedule string
	Command  string
}

type CronBackend interface {
	Sync(entries []CronEntry) error
}

type SystemUser struct {
	Username string
	UID      int
	GID      int
}

type UserManager interface {
	EnsureSystemUser(username string) (*SystemUser, error)
	Lookup(username string) (*SystemUser, error)
	ValidateSiteUser(username string) error
}
