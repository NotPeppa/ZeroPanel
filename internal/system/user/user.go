package user

import (
	"context"
	"errors"
	"fmt"
	osuser "os/user"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

var validUsernameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{1,31}$`)

var forbiddenSiteUsers = map[string]bool{
	"root":      true,
	"nginx":     true,
	"www-data":  true,
	"caddy":     true,
	"apache":    true,
	"httpd":     true,
	"nobody":    true,
	"daemon":    true,
	"zeropanel": true,
}

type Manager struct {
	family string
	runner *sysExec.Runner
}

func NewManager(family string, runner *sysExec.Runner) *Manager {
	return &Manager{family: family, runner: runner}
}

func (m *Manager) Lookup(username string) (*system.SystemUser, error) {
	u, err := osuser.Lookup(username)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, err
	}
	return &system.SystemUser{
		Username: u.Username,
		UID:      uid,
		GID:      gid,
	}, nil
}

// EnsureSystemUser creates a system user (nologin, no home directory) if it does not exist.
func (m *Manager) EnsureSystemUser(username string) (*system.SystemUser, error) {
	if !validUsernameRe.MatchString(username) {
		return nil, fmt.Errorf("invalid system username %q", username)
	}
	if existing, err := m.Lookup(username); err == nil {
		return existing, nil
	}

	ctx := context.Background()
	if m.family == "alpine" {
		// BusyBox addgroup + adduser
		_, _ = m.runner.Run(ctx, 15*time.Second, "addgroup", "-S", username)
		if _, err := m.runner.Run(ctx, 15*time.Second, "adduser", "-S", "-D", "-H", "-s", "/sbin/nologin", "-G", username, username); err != nil {
			return nil, fmt.Errorf("alpine adduser %s: %w", username, err)
		}
	} else {
		if _, err := m.runner.Run(ctx, 15*time.Second, "useradd", "--system", "--no-create-home", "--user-group", "--shell", "/sbin/nologin", username); err != nil {
			return nil, fmt.Errorf("useradd %s: %w", username, err)
		}
	}
	return m.Lookup(username)
}

// ValidateSiteUser enforces §9.3.1: sites must never run as root, web server user, zeropanel, or system uid < 1000 (except zp_*).
func (m *Manager) ValidateSiteUser(username string) error {
	username = strings.TrimSpace(username)
	if !validUsernameRe.MatchString(username) {
		return fmt.Errorf("invalid site username %q", username)
	}
	if forbiddenSiteUsers[username] {
		return fmt.Errorf("user %q is forbidden for running websites", username)
	}
	if u, err := m.Lookup(username); err == nil {
		if u.UID == 0 {
			return errors.New("website user cannot have UID 0")
		}
		if u.UID < 1000 && !strings.HasPrefix(username, "zp_") {
			return fmt.Errorf("existing user %q has system UID %d (< 1000) and is not a panel-managed zp_* user", username, u.UID)
		}
	}
	return nil
}
