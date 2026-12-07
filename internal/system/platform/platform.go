package platform

import (
	"log/slog"
	"sync"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/system/cron"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/fw"
	"github.com/NotPeppa/ZeroPanel/internal/system/mac"
	"github.com/NotPeppa/ZeroPanel/internal/system/pkg"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
	"github.com/NotPeppa/ZeroPanel/internal/system/user"
)

type hostPlatform struct {
	mu     sync.RWMutex
	runner *sysExec.Runner
	info   system.OSInfo
	pkg    system.PkgManager
	svc    system.ServiceManager
	fw     system.Firewall
	mac    system.MAC
	cron   system.CronBackend
	users  system.UserManager
}

func Detect(logger *slog.Logger) system.Platform {
	info := system.DetectOS()
	runner := sysExec.NewRunner(logger)
	return &hostPlatform{
		runner: runner,
		info:   info,
		pkg:    pkg.NewManager(info.Family, runner),
		svc:    svc.NewManager(info.InitSystem, runner),
		fw:     fw.Detect(runner),
		mac:    mac.Detect(runner),
		cron:   cron.NewBackend(info.Family),
		users:  user.NewManager(info.Family, runner),
	}
}

func (p *hostPlatform) Info() system.OSInfo            { return p.info }
func (p *hostPlatform) Pkg() system.PkgManager         { return p.pkg }
func (p *hostPlatform) Service() system.ServiceManager { return p.svc }
func (p *hostPlatform) Firewall() system.Firewall {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.fw
}
func (p *hostPlatform) SetFirewall(next system.Firewall) {
	if next == nil {
		return
	}
	p.mu.Lock()
	p.fw = next
	p.mu.Unlock()
}
func (p *hostPlatform) MAC() system.MAC          { return p.mac }
func (p *hostPlatform) Cron() system.CronBackend { return p.cron }
func (p *hostPlatform) Users() system.UserManager { return p.users }
