package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/auth"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/logrotate"
	"github.com/NotPeppa/ZeroPanel/internal/module"
	"github.com/NotPeppa/ZeroPanel/internal/module/appstore"
	"github.com/NotPeppa/ZeroPanel/internal/module/cert"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	"github.com/NotPeppa/ZeroPanel/internal/module/database"
	"github.com/NotPeppa/ZeroPanel/internal/module/docker"
	"github.com/NotPeppa/ZeroPanel/internal/module/ecs"
	"github.com/NotPeppa/ZeroPanel/internal/module/fail2ban"
	"github.com/NotPeppa/ZeroPanel/internal/module/files"
	"github.com/NotPeppa/ZeroPanel/internal/module/firewall"
	"github.com/NotPeppa/ZeroPanel/internal/module/ftp"
	"github.com/NotPeppa/ZeroPanel/internal/module/netopt"
	"github.com/NotPeppa/ZeroPanel/internal/module/overview"
	phpMod "github.com/NotPeppa/ZeroPanel/internal/module/php"
	"github.com/NotPeppa/ZeroPanel/internal/module/process"
	"github.com/NotPeppa/ZeroPanel/internal/module/service"
	"github.com/NotPeppa/ZeroPanel/internal/module/terminal"
	"github.com/NotPeppa/ZeroPanel/internal/module/website"
	"github.com/NotPeppa/ZeroPanel/internal/node"
	"github.com/NotPeppa/ZeroPanel/internal/notify"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/server"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

const GatewaySystemUser = "zeropanel"

// RunCore starts `zp serve` (the privileged Core daemon) and supervises the unprivileged `_gateway` child process.
func RunCore(cfgPath string) error {
	cfgPath = config.ResolvePath(cfgPath)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}

	if err := ensureDirectories(cfg); err != nil {
		return err
	}

	rotator, err := logrotate.NewRotatingWriter(cfg.PanelLogPath(), cfg.Log.MaxSizeMB, cfg.Log.MaxFiles)
	if err != nil {
		return err
	}
	defer rotator.Close()
	logger := logrotate.NewLogger(cfg.Log.Level, os.Stderr, rotator)

	plat := platform.Detect(logger)

	// Load or initialize core secrets (0600 root only).
	masterKey, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath())
	if err != nil {
		return fmt.Errorf("load secret key: %w", err)
	}
	sealBox, err := security.NewSealBox(masterKey)
	if err != nil {
		return fmt.Errorf("init seal box: %w", err)
	}
	idPriv, err := security.LoadOrCreateIdentityKey(cfg.IdentityKeyPath())
	if err != nil {
		return fmt.Errorf("load identity key: %w", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	// Recover unconfirmed pending rollback journal if core restarted during a 60s window (§10.8).
	recoverPendingRollbackIfAny(cfgPath, cfg, st, logger)

	if cfg.Server.TLSMode == "self-signed" {
		if err := security.EnsureSelfSignedCert(cfg.TLSCertPath(), cfg.TLSKeyPath(), cfg.Server.Domain); err != nil {
			return fmt.Errorf("ensure self-signed TLS cert: %w", err)
		}
	}

	// Determine gateway UID/GID (drops privileges to `zeropanel` when running as root).
	gwUID := uint32(os.Geteuid())
	gwGID := uint32(os.Getegid())
	isRoot := os.Geteuid() == 0
	if isRoot {
		sysUser, err := plat.Users().Lookup(GatewaySystemUser)
		if err != nil {
			sysUser, err = plat.Users().EnsureSystemUser(GatewaySystemUser)
			if err != nil {
				return fmt.Errorf("ensure %s system user: %w", GatewaySystemUser, err)
			}
		}
		gwUID = uint32(sysUser.UID)
		gwGID = uint32(sysUser.GID)
		syncGatewayFilePermissions(cfgPath, cfg, int(gwGID))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	gwCtrl := newGatewayController(cfgPath, isRoot, gwUID, gwGID, rotator, logger)
	if err := gwCtrl.StartOrReload(ctx, cfg); err != nil {
		return err
	}
	defer gwCtrl.Close()

	startedAt := time.Now()
	issuer := ipc.NewTokenIssuer(idPriv)
	verifier := ipc.NewTokenVerifier(issuer.PublicKey(), "local")
	if cfg.Node.Role == "agent" && cfg.Node.ID != "" {
		if masterPub := node.LoadSavedMasterIdentityPub(cfg); len(masterPub) > 0 {
			verifier.SetMasterTrust(masterPub, cfg.Node.ID)
		}
	}
	authSvc := auth.NewService(st, sealBox)
	notifyEngine := notify.NewEngine(st, sealBox, notify.Hooks{})
	taskMgr := task.NewManager(st, cfg.Paths.LogDir)
	runner := sysExec.NewRunner(logger)

	ovMod := overview.New(plat, cfg, st, startedAt, gwCtrl.PID)
	webMod := website.New(plat, cfg, st, taskMgr, runner)
	certMod := cert.New(cfg, st, sealBox, taskMgr, webMod.ReloadActiveEngine)

	mods := []module.Module{
		ovMod,
		files.New(st, "/"),
		terminal.New(cfg, st, authSvc, 0),
		process.New(st),
		service.New(plat, st),
		cronMod.New(plat, cfgPath, cfg, st),
		firewall.New(plat, cfg, st),
		webMod,
		certMod,
		phpMod.New(plat, cfg, st, taskMgr),
		appstore.New(plat, cfg, st, sealBox, taskMgr, runner),
		database.New(plat, cfg, st, sealBox, taskMgr, runner),
		docker.New(plat, cfg, st, authSvc, taskMgr, runner),
		fail2ban.New(plat, cfg, st, taskMgr, runner),
		ftp.New(plat, cfg, st, sealBox, taskMgr, runner),
		ecs.New(plat, cfg, st, taskMgr),
		netopt.New(plat, cfg, st),
	}
	for _, mod := range mods {
		if ok, _ := mod.Available(plat); ok {
			if err := mod.Start(ctx); err != nil {
				logger.Warn("module start warning", "module", mod.ID(), "err", err)
			}
		}
	}
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, mod := range mods {
			_ = mod.Stop(stopCtx)
		}
	}()

	coreSrv := server.NewCoreServer(server.Options{
		ConfigPath:     cfgPath,
		Config:         cfg,
		Store:          st,
		SealBox:        sealBox,
		Notify:         notifyEngine,
		Auth:           authSvc,
		Issuer:         issuer,
		Verifier:       verifier,
		Platform:       plat,
		Tasks:          taskMgr,
		Modules:        mods,
		Logger:         logger,
		StartedAt:      startedAt,
		GatewayUID:     gwUID,
		GatewayPIDFunc: gwCtrl.PID,
		ReloadGatewayFunc: func(nextCfg *config.Config) error {
			if isRoot {
				syncGatewayFilePermissions(cfgPath, nextCfg, int(gwGID))
			}
			return gwCtrl.StartOrReload(ctx, nextCfg)
		},
		AllowSameUIDAdmin: !isRoot,
	})
	certMod.SetRemoteDispatch(coreSrv.DispatchRemoteNode)
	ovMod.SetSampleObserver(func(sampleCtx context.Context, snap overview.OverviewResponse) {
		disp := snap.DisplayName
		if disp == "" {
			disp = snap.Hostname
		}
		notifyEngine.EvaluateResourceSampleWithNet(sampleCtx, snap.NodeID, disp, snap.CPUPercent, snap.MemPercent, snap.DiskPercent, snap.NetRxBps, snap.NetTxBps)
		notifyEngine.EvaluateCertificatesExpiring(sampleCtx)
		coreSrv.EvaluateClusterNodesHealth(sampleCtx)
	})

	// Bind Unix domain socket core.sock (root:zeropanel 0660).
	sockPath := cfg.CoreSocketPath()
	_ = os.Remove(sockPath)
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen core.sock (%s): %w", sockPath, err)
	}
	defer func() {
		_ = unixLn.Close()
		_ = os.Remove(sockPath)
	}()
	if isRoot {
		_ = os.Chown(cfg.Paths.RunDir, 0, int(gwGID))
		// 0751 (rwxr-x--x) lets non-root nginx/caddy traverse into /run/zeropanel/php/site-*.sock
		// without listing RunDir, while core.sock stays strictly 0660 root:zeropanel + SO_PEERCRED.
		_ = os.Chmod(cfg.Paths.RunDir, 0o751)
		_ = os.Chown(sockPath, 0, int(gwGID))
	}
	_ = os.Chmod(sockPath, 0o660)

	httpServer := coreSrv.HTTPServer()
	coreErrCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(unixLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			coreErrCh <- err
		}
	}()

	monitorCtx, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		coreSrv.RunWebsiteMonitorAlerts(monitorCtx)
	}()
	defer func() {
		stopMonitor()
		<-monitorDone
	}()

	logger.Info("zeropanel core ready",
		"listen", cfg.ListenAddr(),
		"role", cfg.Node.Role,
		"safe_mode", cfg.Node.SafeMode,
		"socket", sockPath,
	)

	select {
	case <-ctx.Done():
		logger.Info("shutting down zeropanel core")
	case err := <-coreErrCh:
		return fmt.Errorf("core server error: %w", err)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpServer.Shutdown(shutCtx)
}

func recoverPendingRollbackIfAny(cfgPath string, cfg *config.Config, st *store.Store, logger *slog.Logger) {
	snapFile := server.PendingSnapshotFile(cfg.Paths.DataDir)
	raw, err := os.ReadFile(snapFile)
	if err != nil {
		return
	}
	var snap server.PendingRollbackSnapshot
	if err := json.Unmarshal(raw, &snap); err == nil {
		logger.Warn("detected unconfirmed panel config change on startup; restoring previous config")
		*cfg = snap.PrevConfig
		_ = cfg.Save(cfgPath)
		if snap.HadWhitelist && snap.PrevWhitelist != "" {
			_ = st.SetSetting(context.Background(), "ip_whitelist", snap.PrevWhitelist)
		} else {
			_ = st.DeleteSetting(context.Background(), "ip_whitelist")
		}
		_ = st.WriteAudit(context.Background(), snap.Actor, snap.ClientIP, "settings.auto_rollback", "panel", "success", "startup_recovery")
	}
	_ = os.Remove(snapFile)
}

func syncGatewayFilePermissions(cfgPath string, cfg *config.Config, gwGID int) {
	_ = os.Chown(filepath.Dir(cfgPath), 0, gwGID)
	_ = os.Chmod(filepath.Dir(cfgPath), 0o750)
	_ = os.Chown(cfgPath, 0, gwGID)
	_ = os.Chmod(cfgPath, 0o640)
	_ = os.Chown(cfg.TLSDir(), 0, gwGID)
	_ = os.Chmod(cfg.TLSDir(), 0o750)
	_ = os.Chown(cfg.TLSCertPath(), 0, gwGID)
	_ = os.Chown(cfg.TLSKeyPath(), 0, gwGID)
	_ = os.Chmod(cfg.TLSKeyPath(), 0o640)
	_ = os.Chown(cfg.ClusterCACertPath(), 0, gwGID)
	_ = os.Chown(cfg.AgentCertPath(), 0, gwGID)
	_ = os.Chown(cfg.AgentKeyPath(), 0, gwGID)
	_ = os.Chmod(cfg.AgentKeyPath(), 0o640)
	_ = os.Chown(cfg.MasterCACertPath(), 0, gwGID)
	_ = os.Chown(cfg.MasterIdentityPubPath(), 0, gwGID)
	_ = os.Chmod(cfg.MasterIdentityPubPath(), 0o640)
}

// gatewayController supervises `_gateway` and supports zero-core-downtime listener & config hot-reload.
type gatewayController struct {
	cfgPath   string
	dropPrivs bool
	uid       uint32
	gid       uint32
	logWriter io.Writer
	logger    *slog.Logger

	mu           sync.Mutex
	listenerFile *os.File
	listenAddr   string
	workerCancel context.CancelFunc
	workerDone   chan struct{}
	pid          atomic.Int32
}

func newGatewayController(cfgPath string, dropPrivs bool, uid, gid uint32, logWriter io.Writer, logger *slog.Logger) *gatewayController {
	return &gatewayController{
		cfgPath:   cfgPath,
		dropPrivs: dropPrivs,
		uid:       uid,
		gid:       gid,
		logWriter: logWriter,
		logger:    logger,
	}
}

func (g *gatewayController) PID() int {
	return int(g.pid.Load())
}

func (g *gatewayController) StartOrReload(parentCtx context.Context, nextCfg *config.Config) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if nextCfg.Node.Role == "agent" {
		g.stopLocked()
		if nextCfg.Node.ID != "" && nextCfg.Node.MasterURL != "" {
			g.startWorkerLocked(parentCtx)
		}
		return nil
	}

	targetAddr := nextCfg.ListenAddr()
	var nextFile *os.File
	needRebind := g.listenerFile == nil || g.listenAddr != targetAddr

	if needRebind {
		// If changing port/address, verify new bind BEFORE tearing down old listener unless same port on wildcard/loopback conflict.
		samePortDiffIP := g.listenerFile != nil && samePort(g.listenAddr, targetAddr)
		if samePortDiffIP {
			g.stopWorkerOnlyLocked()
			_ = g.listenerFile.Close()
			g.listenerFile = nil
		}
		tcpLn, err := net.Listen("tcp", targetAddr)
		if err != nil {
			// If we had closed the old listener for same-port rebind (e.g. 0.0.0.0 -> 127.0.0.1) and failed, try rebinding previous addr.
			if samePortDiffIP && g.listenAddr != "" {
				if prevLn, err2 := net.Listen("tcp", g.listenAddr); err2 == nil {
					if pf, err3 := prevLn.(*net.TCPListener).File(); err3 == nil {
						g.listenerFile = pf
						g.startWorkerLocked(parentCtx)
					}
					_ = prevLn.Close()
				}
			}
			return fmt.Errorf("bind %s: %w", targetAddr, err)
		}
		f, err := tcpLn.(*net.TCPListener).File()
		_ = tcpLn.Close()
		if err != nil {
			return fmt.Errorf("dup listener fd: %w", err)
		}
		nextFile = f
	}

	// Stop existing gateway supervisor loop cleanly
	g.stopWorkerOnlyLocked()
	if nextFile != nil {
		if g.listenerFile != nil {
			_ = g.listenerFile.Close()
		}
		g.listenerFile = nextFile
		g.listenAddr = targetAddr
	}

	g.startWorkerLocked(parentCtx)
	return nil
}

func (g *gatewayController) startWorkerLocked(parentCtx context.Context) {
	workerCtx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	g.workerCancel = cancel
	g.workerDone = done
	lf := g.listenerFile

	go func() {
		defer close(done)
		g.superviseLoop(workerCtx, lf)
	}()
}

func (g *gatewayController) stopWorkerOnlyLocked() {
	if g.workerCancel != nil {
		g.workerCancel()
		if g.workerDone != nil {
			<-g.workerDone
		}
		g.workerCancel = nil
		g.workerDone = nil
	}
}

func (g *gatewayController) stopLocked() {
	g.stopWorkerOnlyLocked()
	if g.listenerFile != nil {
		_ = g.listenerFile.Close()
		g.listenerFile = nil
		g.listenAddr = ""
	}
}

func (g *gatewayController) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopLocked()
}

func (g *gatewayController) superviseLoop(ctx context.Context, listenerFile *os.File) {
	exePath, err := os.Executable()
	if err != nil {
		exePath = os.Args[0]
	}

	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		cmd := osexec.Command(exePath, "_gateway", "--config", g.cfgPath)
		if listenerFile != nil {
			cmd.ExtraFiles = []*os.File{listenerFile}
		}
		cmd.Stdout = g.logWriter
		cmd.Stderr = g.logWriter
		cmd.Env = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin",
			"LANG=C",
			"ZP_CONFIG=" + g.cfgPath,
		}
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
		if g.dropPrivs {
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{
					Uid:    g.uid,
					Gid:    g.gid,
					Groups: []uint32{},
				},
			}
		}

		if err := cmd.Start(); err != nil {
			g.logger.Warn("failed to start gateway process", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}

		g.pid.Store(int32(cmd.Process.Pid))
		g.logger.Info("spawned gateway child", "pid", cmd.Process.Pid, "uid", g.uid, "listen", g.listenAddr)

		waitDone := make(chan error, 1)
		go func() {
			waitDone <- cmd.Wait()
		}()

		select {
		case <-ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitDone:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-waitDone
			}
			g.pid.Store(0)
			return
		case err := <-waitDone:
			g.pid.Store(0)
			if ctx.Err() != nil {
				return
			}
			g.logger.Warn("gateway child exited unexpectedly; restarting", "err", err)
			if time.Since(started) > 10*time.Second {
				backoff = 200 * time.Millisecond
			} else if backoff < 3*time.Second {
				backoff *= 2
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}
	}
}

func samePort(a, b string) bool {
	_, pa, err1 := net.SplitHostPort(a)
	_, pb, err2 := net.SplitHostPort(b)
	return err1 == nil && err2 == nil && pa == pb
}

func ensureDirectories(cfg *config.Config) error {
	if err := os.MkdirAll(cfg.Paths.DataDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(cfg.Paths.DataDir, 0o711)
	for _, sub := range []string{"backups", "certs", "recipes", "bin"} {
		p := filepath.Join(cfg.Paths.DataDir, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		if sub == "certs" && os.Geteuid() == 0 {
			if g, err := osuser.LookupGroup("caddy"); err == nil {
				if gid, err := strconv.Atoi(g.Gid); err == nil && gid > 0 {
					_ = os.Chown(p, 0, gid)
					_ = os.Chmod(p, 0o750)
					continue
				}
			}
		}
		_ = os.Chmod(p, 0o700)
	}
	if err := os.MkdirAll(cfg.TLSDir(), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Paths.LogDir, 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Paths.RunDir, 0o751); err != nil {
		return err
	}
	return nil
}
