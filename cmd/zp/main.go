package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	"github.com/NotPeppa/ZeroPanel/internal/app"
	"github.com/NotPeppa/ZeroPanel/internal/cli"
	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/gateway"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	"github.com/NotPeppa/ZeroPanel/internal/mcp"
	"github.com/NotPeppa/ZeroPanel/internal/module/cert"
	cronMod "github.com/NotPeppa/ZeroPanel/internal/module/cron"
	"github.com/NotPeppa/ZeroPanel/internal/module/website"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	ctx := context.Background()

	// Extract global --config if passed before or after subcommand
	cfgPath, rest := extractConfigFlag(args)
	actions := cli.NewActions(cfgPath, os.Stdout)

	// No arguments -> Interactive numeric menu (§10.2)
	if len(rest) == 0 {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			printHelp()
			return nil
		}
		if os.Geteuid() != 0 && os.Getenv("ZP_DEV_NONROOT") == "" {
			return fmt.Errorf("请使用 root 权限打开管理菜单: sudo zp")
		}
		return actions.RunInteractiveMenu(ctx)
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "help", "-h", "--help":
		printHelp()
		return nil

	case "version", "-v", "--version":
		fmt.Println(version.Full())
		return nil

	// Internal daemon commands (§10.2)
	case "serve":
		return app.RunCore(cfgPath)

	case "_gateway":
		return gateway.RunChild(config.ResolvePath(cfgPath))

	case "_upgrade":
		fs := flag.NewFlagSet("_upgrade", flag.ContinueOnError)
		specFile := fs.String("spec", "", "Path to pending upgrade JSON spec")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if *specFile == "" {
			return fmt.Errorf("usage: zp _upgrade --spec <spec.json>")
		}
		raw, err := os.ReadFile(*specFile)
		if err != nil {
			return err
		}
		var spec lifecycle.UpgradeSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			return err
		}
		if spec.ConfigPath == "" {
			spec.ConfigPath = cfgPath
		}
		return lifecycle.ExecuteUpgrade(ctx, actions.Platform, spec, lifecycle.UpgradeHooks{})

	case "cron-run":
		if len(subArgs) < 1 {
			return fmt.Errorf("usage: zp cron-run <job-id>")
		}
		jobID, err := strconv.ParseInt(subArgs[0], 10, 64)
		if err != nil {
			return err
		}
		cfg, err := config.Load(config.ResolvePath(cfgPath))
		if err != nil {
			return err
		}
		st, err := store.Open(cfg.DBPath())
		if err != nil {
			return err
		}
		defer st.Close()
		rec, err := cronMod.ExecuteJob(ctx, cfg, st, jobID)
		if err != nil {
			return err
		}
		if rec.ExitCode != 0 {
			os.Exit(rec.ExitCode)
		}
		return nil

	case "cert-renew":
		cfg, err := config.Load(config.ResolvePath(cfgPath))
		if err != nil {
			return err
		}
		masterKey, err := security.LoadOrCreateSecretKey(cfg.SecretKeyPath())
		if err != nil {
			return err
		}
		sealBox, err := security.NewSealBox(masterKey)
		if err != nil {
			return err
		}
		st, err := store.Open(cfg.DBPath())
		if err != nil {
			return err
		}
		defer st.Close()
		webMod := website.New(actions.Platform, cfg, st, nil, sysExec.NewRunner(nil))
		renewedIDs, err := cert.RenewExpiringCertificatesWithIDs(ctx, cfg, st, sealBox, webMod.ReloadActiveEngine)
		if err != nil {
			return err
		}
		if len(renewedIDs) > 0 && cfg.Node.Role == "master" {
			ipcCli := ipc.NewClient(cfg.CoreSocketPath())
			for _, certID := range renewedIDs {
				var syncResp struct {
					Results []cert.CertSyncResult `json:"results"`
				}
				if sErr := ipcCli.PostJSON(ctx, fmt.Sprintf("/_cli/certs/%d/auto-sync", certID), nil, &syncResp); sErr != nil {
					fmt.Printf("Certificate #%d auto-sync skipped (core unreachable or error): %v\n", certID, sErr)
					continue
				}
				for _, res := range syncResp.Results {
					if res.Status == "success" {
						fmt.Printf("Certificate #%d auto-synced to node %s (remote_id=%d, reloaded=%v)\n", certID, res.NodeID, res.RemoteCertID, res.Reloaded)
					} else {
						fmt.Printf("Certificate #%d auto-sync to node %s failed: %s\n", certID, res.NodeID, res.Error)
					}
				}
			}
		}
		fmt.Printf("Certificate renewal check finished: renewed=%d\n", len(renewedIDs))
		return nil

	case "setup":
		fs := flag.NewFlagSet("setup", flag.ContinueOnError)
		port := fs.Int("port", 0, "Panel listen port (default 9800)")
		entry := fs.String("entry", "", "Custom safety entry path")
		adminUser := fs.String("username", "", "Initial admin username (random if empty)")
		adminPass := fs.String("password", "", "Initial admin password (random if empty)")
		dataDir := fs.String("data-dir", "", "Override data directory")
		logDir := fs.String("log-dir", "", "Override log directory")
		runDir := fs.String("run-dir", "", "Override runtime socket directory")
		assumeYes := fs.Bool("y", false, "Non-interactive mode (accept defaults without prompting)")
		assumeYesLong := fs.Bool("yes", false, "Non-interactive mode (accept defaults without prompting)")
		devMode := fs.Bool("dev", false, "Allow non-root / non-Linux setup for local development")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}

		noPrompt := *assumeYes || *assumeYesLong
		interactive := false
		var promptIn io.Reader
		var openedTTY *os.File
		if !noPrompt && term.IsTerminal(int(os.Stdout.Fd())) {
			if term.IsTerminal(int(os.Stdin.Fd())) {
				interactive = true
				promptIn = os.Stdin
			} else if tty, tErr := os.Open("/dev/tty"); tErr == nil {
				// Supports `curl -fsSL .../install.sh | sudo sh` where stdin is piped from curl
				openedTTY = tty
				defer openedTTY.Close()
				interactive = true
				promptIn = openedTTY
			}
		}

		_, err := actions.RunSetup(ctx, cli.SetupOptions{
			ConfigPath:  cfgPath,
			Port:        *port,
			Entry:       *entry,
			AdminUser:   *adminUser,
			AdminPass:   *adminPass,
			DataDir:     *dataDir,
			LogDir:      *logDir,
			RunDir:      *runDir,
			AssumeYes:   noPrompt,
			Interactive: interactive,
			PromptIn:    promptIn,
			DevMode:     *devMode,
		})
		return err

	// Automation CLI subcommands sharing exact action implementations (§10.2)
	case "start":
		return actions.Start()
	case "stop":
		return actions.Stop()
	case "restart":
		return actions.Restart()
	case "info", "status":
		return actions.PrintInfo(ctx)

	case "passwd":
		fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
		random := fs.Bool("random", false, "Generate random password")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		var input string
		if !*random && fs.NArg() > 0 {
			input = fs.Arg(0)
		}
		pw, err := actions.ResetPassword(ctx, input)
		if err != nil {
			return err
		}
		fmt.Printf("Password updated: %s\n", pw)
		return nil

	case "username":
		if len(subArgs) < 1 {
			return fmt.Errorf("usage: zp username <new-name>")
		}
		return actions.ChangeUsername(ctx, subArgs[0])

	case "port":
		if len(subArgs) < 1 {
			return fmt.Errorf("usage: zp port <1-65535>")
		}
		p, err := strconv.Atoi(subArgs[0])
		if err != nil {
			return err
		}
		url, err := actions.ChangePort(ctx, p)
		if err != nil {
			return err
		}
		fmt.Printf("Port updated. Access URL: %s\n", url)
		return nil

	case "entry":
		var entry string
		if len(subArgs) > 0 && subArgs[0] != "--random" {
			entry = subArgs[0]
		}
		url, err := actions.ChangeEntry(ctx, entry)
		if err != nil {
			return err
		}
		fmt.Printf("Safety entry updated. Access URL: %s\n", url)
		return nil

	case "whitelist":
		if len(subArgs) > 0 && subArgs[0] == "clear" {
			return actions.ClearWhitelist(ctx)
		}
		return fmt.Errorf("usage: zp whitelist clear")

	case "2fa":
		if len(subArgs) > 0 && (subArgs[0] == "off" || subArgs[0] == "disable") {
			return actions.Disable2FA(ctx)
		}
		return fmt.Errorf("usage: zp 2fa off")

	case "oidc":
		if len(subArgs) > 0 && (subArgs[0] == "off" || subArgs[0] == "disable") {
			if err := actions.DisableOIDC(ctx); err != nil {
				return err
			}
			fmt.Println("OIDC login disabled and local password login restored.")
			return nil
		}
		return fmt.Errorf("usage: zp oidc off")

	case "safe-mode":
		var toggle *bool
		if len(subArgs) > 0 {
			switch strings.ToLower(subArgs[0]) {
			case "on", "true", "1":
				v := true
				toggle = &v
			case "off", "false", "0":
				v := false
				toggle = &v
			default:
				return fmt.Errorf("usage: zp safe-mode [on|off]")
			}
		}
		on, url, err := actions.SetSafeMode(ctx, toggle)
		if err != nil {
			return err
		}
		fmt.Printf("safe_mode=%v url=%s\n", on, url)
		return nil

	case "logs":
		fs := flag.NewFlagSet("logs", flag.ContinueOnError)
		lines := fs.Int("n", 60, "Number of lines")
		_ = fs.Parse(subArgs)
		return actions.ShowLogs(*lines)

	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
		fix := fs.Bool("fix", false, "Automatically repair fixable issues")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		return actions.Doctor(ctx, *fix)

	case "backup":
		fs := flag.NewFlagSet("backup", flag.ContinueOnError)
		pw := fs.String("password", "", "Optional password to encrypt backup archive")
		keep := fs.Int("keep", 0, "Optional retention count (prune older backups)")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		path, err := actions.BackupWithOptions(ctx, *pw, *keep)
		if err != nil {
			return err
		}
		fmt.Println(path)
		return nil

	case "restore":
		fs := flag.NewFlagSet("restore", flag.ContinueOnError)
		pw := fs.String("password", "", "Optional password for encrypted backup archive")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: zp restore [--password <pw>] <backup.tar.gz[.enc]>")
		}
		return actions.RestoreWithPassword(ctx, fs.Arg(0), *pw)

	case "update":
		fs := flag.NewFlagSet("update", flag.ContinueOnError)
		ch := fs.String("channel", "stable", "Release channel (stable|beta)")
		mfURL := fs.String("manifest-url", "", "Override release manifest URL")
		checkOnly := fs.Bool("check", false, "Only check for available updates")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if *checkOnly {
			res, err := actions.CheckUpdate(ctx, *ch, *mfURL)
			if err != nil {
				return err
			}
			fmt.Printf("channel=%s current=%s latest=%s has_update=%v\n", res.Channel, res.CurrentVersion, res.LatestVersion, res.HasUpdate)
			return nil
		}
		return actions.UpdatePanel(ctx, *ch, *mfURL)

	case "rollback":
		meta, err := actions.RollbackPanel(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("Rolled back to v%s\n", meta.PreviousVersion)
		return nil

	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
		serverURL := fs.String("url", os.Getenv("ZP_MCP_URL"), "ZeroPanel base URL including entry (e.g. https://host:9800/entry)")
		apiKey := fs.String("api-key", os.Getenv("ZP_API_KEY"), "ZeroPanel API Key (zp_live_...)")
		envInsecure := strings.TrimSpace(os.Getenv("ZP_MCP_INSECURE"))
		defaultInsecure := envInsecure == "1" || strings.EqualFold(envInsecure, "true")
		insecure := fs.Bool("insecure", defaultInsecure, "Allow self-signed TLS certificate on remote ZeroPanel")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		var unixSock string
		if strings.TrimSpace(*serverURL) == "" {
			if cfg, err := config.Load(config.ResolvePath(cfgPath)); err == nil {
				unixSock = cfg.CoreSocketPath()
			}
		}
		return mcp.RunStdioBridge(ctx, mcp.StdioOptions{
			ServerURL:  *serverURL,
			APIKey:     *apiKey,
			Insecure:   *insecure,
			UnixSocket: unixSock,
		}, os.Stdin, os.Stdout)

	case "node":
		if len(subArgs) < 1 {
			return fmt.Errorf("usage: zp node <master | token | join <url> --token <t> [--insecure] | leave>")
		}
		switch subArgs[0] {
		case "master":
			if err := actions.PromoteToMaster(ctx); err != nil {
				return err
			}
			fmt.Println("Node promoted to master role.")
			return nil
		case "token":
			fs := flag.NewFlagSet("node token", flag.ContinueOnError)
			note := fs.String("note", "", "Optional note")
			if err := fs.Parse(subArgs[1:]); err != nil {
				return err
			}
			cmdStr, err := actions.CreateJoinTokenCLI(ctx, *note)
			if err != nil {
				return err
			}
			fmt.Println(cmdStr)
			return nil
		case "join":
			if len(subArgs) < 2 {
				return fmt.Errorf("usage: zp node join <master-url> --token <token> [--insecure]")
			}
			var masterURL string
			flagArgs := subArgs[1:]
			if !strings.HasPrefix(subArgs[1], "-") {
				masterURL = subArgs[1]
				flagArgs = subArgs[2:]
			}
			fs := flag.NewFlagSet("node join", flag.ContinueOnError)
			tok := fs.String("token", "", "15-minute single-use join token")
			insec := fs.Bool("insecure", false, "Allow self-signed TLS on initial bootstrap (pins cert via TOFU)")
			fp := fs.String("fingerprint", "", "Pin Master TLS certificate SHA-256 hex fingerprint (recommended for self-signed TLS)")
			dataDir := fs.String("data-dir", "", "Override data directory (/var/lib/zeropanel)")
			logDir := fs.String("log-dir", "", "Override log directory (/var/log/zeropanel)")
			runDir := fs.String("run-dir", "", "Override runtime socket directory (/run/zeropanel)")
			dev := fs.Bool("dev", false, "Development mode (skip root/OS check)")
			if err := fs.Parse(flagArgs); err != nil {
				return err
			}
			if masterURL == "" && fs.NArg() > 0 {
				masterURL = fs.Arg(0)
			}
			if masterURL == "" {
				return fmt.Errorf("usage: zp node join <master-url> --token <token> [--fingerprint <sha256> | --insecure]")
			}
			if *tok == "" {
				return fmt.Errorf("missing required --token")
			}
			if _, err := actions.NodeJoinWithOptions(ctx, cli.NodeJoinOptions{
				MasterURL:             masterURL,
				Token:                 *tok,
				InsecureTLS:           *insec,
				MasterCertFingerprint: *fp,
				DataDir:               *dataDir,
				LogDir:                *logDir,
				RunDir:                *runDir,
				DevMode:               *dev,
			}); err != nil {
				return err
			}
			return nil
		case "leave":
			if err := actions.NodeLeave(ctx); err != nil {
				return err
			}
			fmt.Println("Left cluster and restored standalone role.")
			return nil
		default:
			return fmt.Errorf("unknown node subcommand %q", subArgs[0])
		}

	case "uninstall":
		fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
		purge := fs.Bool("purge", false, "Also delete /var/lib/zeropanel data and zeropanel user")
		cronOpt := fs.String("cron", "comment", "How to handle cron jobs: comment | delete")
		removeSites := fs.Bool("remove-sites", false, "Also stop site daemons, delete managed website directories, and remove zp_* users")
		removeRuntimes := fs.Bool("remove-runtimes", false, "Also stop & uninstall Nginx, Caddy, PHP-FPM, and managed Java/Python runtimes")
		removeApps := fs.Bool("remove-apps", false, "Also stop & uninstall managed databases and apps (MySQL/MariaDB/PostgreSQL/Redis)")
		purgeAppData := fs.Bool("purge-app-data", false, "Also delete database/app underlying data directories (implies --remove-apps)")
		purgeAll := fs.Bool("purge-all", false, "Full server reset: enable --purge, --cron delete, and remove all managed sites/runtimes/apps/data")
		yes := fs.Bool("y", false, "Confirm non-interactive uninstall")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if !*yes {
			return fmt.Errorf("refusing non-interactive uninstall without -y")
		}
		cronMode := lifecycle.CronCommentOut
		if strings.EqualFold(strings.TrimSpace(*cronOpt), "delete") || *purgeAll {
			cronMode = lifecycle.CronDelete
		}
		uOpts := lifecycle.UninstallOptions{
			Purge:             *purge || *purgeAll,
			CronMode:          cronMode,
			RemoveSites:       *removeSites || *purgeAll,
			RemoveWebRuntimes: *removeRuntimes || *purgeAll,
			RemoveApps:        *removeApps || *purgeAppData || *purgeAll,
			PurgeAppData:      *purgeAppData || *purgeAll,
		}
		return actions.UninstallWithFullOptions(ctx, uOpts)

	default:
		return fmt.Errorf("unknown command %q (run 'zp' in terminal for interactive menu or 'zp help')", sub)
	}
}

func extractConfigFlag(args []string) (string, []string) {
	var cfgPath string
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--config" || arg == "-c" {
			if i+1 < len(args) {
				cfgPath = args[i+1]
				i++
				continue
			}
		} else if strings.HasPrefix(arg, "--config=") {
			cfgPath = strings.TrimPrefix(arg, "--config=")
			continue
		}
		rest = append(rest, arg)
	}
	return cfgPath, rest
}

func printHelp() {
	fmt.Printf(`ZeroPanel v%s - Lightweight Server Management Panel

Usage:
  zp                        Open interactive numeric management menu (recommended)
  zp setup [-y] [flags]     Initialize ZeroPanel (interactive wizard on TTY, or -y for silent defaults)

Scripting commands:
  zp start | stop | restart Control panel service
  zp info                   Show panel status and access URL
  zp passwd [--random]      Reset admin password
  zp username <name>        Change admin username
  zp port <port>            Change panel listen port
  zp entry [path|--random]  Change safety entry prefix
  zp whitelist clear        Clear IP whitelist
  zp 2fa off                Disable admin 2FA
  zp oidc off               Disable OIDC SSO and restore local password login
  zp safe-mode [on|off]     Toggle localhost-only safe mode
  zp doctor [--fix]         Run self-diagnostics and repair
  zp logs [-n 60]           Print recent panel logs
  zp backup [--keep N]      Create consistent panel backup archive
  zp restore <file>         Restore panel from backup archive
  zp update [--check]       Verify Minisign signature and self-update
  zp rollback               Rollback binary and DB to previous version
  zp mcp [--url URL]        Run Model Context Protocol (MCP) stdio bridge for AI agents
  zp node <join|leave|...>  Multi-server cluster management (master/agent)
  zp uninstall -y [--purge] [--cron comment|delete]
                  [--remove-sites] [--remove-runtimes] [--remove-apps] [--purge-app-data] [--purge-all]
                            Uninstall panel (preserves workloads by default; pass --remove-* / --purge-all to clean)
`, version.Short())
}
