package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/mattn/go-runewidth"
	"golang.org/x/term"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/lifecycle"
	"github.com/NotPeppa/ZeroPanel/internal/version"
)

type menuEntry struct {
	code    string
	labelZH string
	labelEN string
}

var primaryMenuPairs = [][2]menuEntry{
	{{code: "1", labelZH: "启动面板", labelEN: "Start panel"}, {code: "8", labelZH: "修改面板端口", labelEN: "Change port"}},
	{{code: "2", labelZH: "停止面板", labelEN: "Stop panel"}, {code: "9", labelZH: "修改安全入口", labelEN: "Change entry"}},
	{{code: "3", labelZH: "重启面板", labelEN: "Restart panel"}, {code: "10", labelZH: "清空IP白名单", labelEN: "Clear IP whitelist"}},
	{{code: "4", labelZH: "查看面板信息", labelEN: "Show panel info"}, {code: "11", labelZH: "关闭双因素认证", labelEN: "Disable 2FA"}},
	{{code: "5", labelZH: "修改管理员密码", labelEN: "Reset admin password"}, {code: "12", labelZH: "开/关安全模式", labelEN: "Toggle safe mode"}},
	{{code: "6", labelZH: "修改管理员用户名", labelEN: "Change username"}, {code: "13", labelZH: "查看面板日志", labelEN: "View panel logs"}},
	{{code: "7", labelZH: "修复/自检面板", labelEN: "Doctor & repair"}, {code: "14", labelZH: "备份/恢复面板数据", labelEN: "Backup / Restore"}},
}

var secondaryMenuPairs = [][2]menuEntry{
	{{code: "20", labelZH: "更新面板", labelEN: "Update panel"}, {code: "22", labelZH: "多机管理(加入/退出)", labelEN: "Multi-node join/leave"}},
	{{code: "21", labelZH: "回滚到上一版本", labelEN: "Rollback version"}, {code: "99", labelZH: "卸载面板", labelEN: "Uninstall panel"}},
	{{code: "0", labelZH: "退出", labelEN: "Exit"}, {code: "15", labelZH: "关闭OIDC单点登录", labelEN: "Disable OIDC SSO"}},
}

func isEnglishLocale() bool {
	lang := strings.ToLower(os.Getenv("LC_ALL") + " " + os.Getenv("LANG"))
	return strings.Contains(lang, "en_") || strings.HasPrefix(strings.TrimSpace(lang), "en")
}

func colorEnabled() bool {
	if _, exists := os.LookupEnv("NO_COLOR"); exists {
		return false
	}
	return os.Getenv("TERM") != "dumb"
}

func colorize(code, text string) string {
	if !colorEnabled() {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func padDisplayWidth(s string, targetCols int) string {
	w := runewidth.StringWidth(s)
	if w >= targetCols {
		return s + " "
	}
	return s + strings.Repeat(" ", targetCols-w)
}

func formatMenuCell(e menuEntry, en bool) string {
	if e.code == "" {
		return ""
	}
	label := e.labelZH
	if en {
		label = e.labelEN
	}
	numField := fmt.Sprintf("(%s)", e.code)
	if len(numField) < 4 {
		numField += strings.Repeat(" ", 4-len(numField))
	}
	return fmt.Sprintf(" %s %s", numField, label)
}

// RenderMenuBanner renders the aligned dual-column numeric menu (§10.2) into w.
func RenderMenuBanner(w io.Writer, st *PanelState, en bool) {
	title := fmt.Sprintf("============== ZeroPanel 管理工具 v%s ==============", version.Short())
	if en {
		title = fmt.Sprintf("============== ZeroPanel Manager v%s ===============", version.Short())
	}
	fmt.Fprintln(w, title)

	if st != nil {
		var statusDot string
		if st.Running {
			if en {
				statusDot = colorize("32", "● running")
			} else {
				statusDot = colorize("32", "● 运行中")
			}
		} else {
			if en {
				statusDot = colorize("31", "○ stopped")
			} else {
				statusDot = colorize("31", "○ 已停止")
			}
		}
		if en {
			fmt.Fprintf(w, " Status: %s   URL: %s\n", statusDot, st.AccessURL)
			fmt.Fprintf(w, " Role:   %s  OS:  %s\n", st.Role, st.OSSummary)
		} else {
			fmt.Fprintf(w, " 状态: %s   地址: %s\n", statusDot, st.AccessURL)
			fmt.Fprintf(w, " 节点: %s  系统: %s\n", st.Role, st.OSSummary)
		}
	}

	fmt.Fprintln(w, "=======================================================")
	for _, pair := range primaryMenuPairs {
		left := padDisplayWidth(formatMenuCell(pair[0], en), 25)
		right := formatMenuCell(pair[1], en)
		fmt.Fprintln(w, left+right)
	}
	fmt.Fprintln(w, "-------------------------------------------------------")
	for _, pair := range secondaryMenuPairs {
		left := padDisplayWidth(formatMenuCell(pair[0], en), 25)
		right := formatMenuCell(pair[1], en)
		fmt.Fprintln(w, strings.TrimRight(left+right, " "))
	}
	fmt.Fprintln(w, "=======================================================")
}

// RunInteractiveMenu runs the line-oriented numeric rescue & management menu (§10.2).
func (a *Actions) RunInteractiveMenu(ctx context.Context) error {
	en := isEnglishLocale()
	reader := bufio.NewReader(os.Stdin)

	for {
		st, _ := a.InspectState(ctx)
		fmt.Fprintln(a.Out)
		RenderMenuBanner(a.Out, st, en)
		if en {
			fmt.Fprint(a.Out, "Select option: ")
		} else {
			fmt.Fprint(a.Out, "请输入编号: ")
		}

		choice, err := readLine(reader)
		if err != nil {
			fmt.Fprintln(a.Out)
			return nil
		}
		choice = strings.TrimSpace(choice)
		if choice == "0" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			return nil
		}
		if choice == "" {
			continue
		}

		a.dispatchMenuChoice(ctx, reader, choice)

		if en {
			fmt.Fprint(a.Out, "\nPress Enter to return to menu...")
		} else {
			fmt.Fprint(a.Out, "\n按回车返回菜单...")
		}
		_, _ = readLine(reader)
	}
}

func (a *Actions) dispatchMenuChoice(ctx context.Context, reader *bufio.Reader, choice string) {
	switch choice {
	case "1":
		if err := a.Start(); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "面板启动命令已执行")
		}
	case "2":
		if err := a.Stop(); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "面板已停止")
		}
	case "3":
		if err := a.Restart(); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "面板已重启")
		}
	case "4":
		if err := a.PrintInfo(ctx); err != nil {
			printErr(a.Out, err)
		}
	case "5":
		fmt.Fprint(a.Out, "请输入新密码(留空则随机生成): ")
		pw := readPasswordOrLine(reader)
		finalPW, err := a.ResetPassword(ctx, pw)
		if err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("密码已修改为: %s", finalPW))
		}
	case "6":
		fmt.Fprint(a.Out, "请输入新管理员用户名: ")
		name, _ := readLine(reader)
		if err := a.ChangeUsername(ctx, name); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("管理员用户名已修改为: %s", strings.TrimSpace(name)))
		}
	case "7":
		fmt.Fprint(a.Out, "是否自动修复可修复的问题？[y/N]: ")
		ans, _ := readLine(reader)
		fix := strings.EqualFold(strings.TrimSpace(ans), "y")
		if err := a.Doctor(ctx, fix); err != nil {
			printErr(a.Out, err)
		}
	case "8":
		fmt.Fprint(a.Out, "请输入新的面板端口 (1-65535): ")
		raw, _ := readLine(reader)
		p, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			printErr(a.Out, fmt.Errorf("无效端口号 %q", raw))
			return
		}
		url, err := a.ChangePort(ctx, p)
		if err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("端口已更新，新访问地址: %s", url))
		}
	case "9":
		fmt.Fprint(a.Out, "请输入新的安全入口(留空则随机生成，如 /myentry): ")
		entry, _ := readLine(reader)
		url, err := a.ChangeEntry(ctx, entry)
		if err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("安全入口已更新，新访问地址: %s", url))
		}
	case "10":
		if err := a.ClearWhitelist(ctx); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "已清空面板 IP 白名单")
		}
	case "11":
		if err := a.Disable2FA(ctx); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "已关闭管理员双因素认证 (2FA)")
		}
	case "15":
		if err := a.DisableOIDC(ctx); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, "已关闭 OIDC 单点登录并恢复本地密码登录")
		}
	case "12":
		enabled, url, err := a.SetSafeMode(ctx, nil)
		if err != nil {
			printErr(a.Out, err)
		} else if enabled {
			printOK(a.Out, fmt.Sprintf("安全模式已开启(仅监听 127.0.0.1)，请通过 SSH 隧道访问: %s", url))
		} else {
			printOK(a.Out, fmt.Sprintf("安全模式已关闭，当前访问地址: %s", url))
		}
	case "13":
		if err := a.ShowLogs(60); err != nil {
			printErr(a.Out, err)
		}
	case "14":
		fmt.Fprint(a.Out, "请选择操作 [1=创建完整备份 / 2=从备份恢复]: ")
		sub, _ := readLine(reader)
		switch strings.TrimSpace(sub) {
		case "1":
			fmt.Fprint(a.Out, "可选设置备份加密密码 (留空则不加密): ")
			pw := readPasswordOrLine(reader)
			path, err := a.BackupWithOptions(ctx, pw, 0)
			if err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, fmt.Sprintf("备份已生成: %s", path))
				fmt.Fprintln(a.Out, "提示: 备份内含 secret.key 主密钥及全部证书，请妥善保管归档文件。")
			}
		case "2":
			fmt.Fprint(a.Out, "请输入备份文件完整路径: ")
			filePath, _ := readLine(reader)
			filePath = strings.TrimSpace(filePath)
			if filePath == "" {
				return
			}
			var pw string
			if strings.HasSuffix(filePath, ".enc") {
				fmt.Fprint(a.Out, "请输入备份解密密码: ")
				pw = readPasswordOrLine(reader)
			}
			fmt.Fprint(a.Out, "警告: 恢复将覆盖当前配置与数据库并重渲染 Web/PHP/Cron 配置，确认继续请输入 y: ")
			confirm, _ := readLine(reader)
			if !strings.EqualFold(strings.TrimSpace(confirm), "y") {
				fmt.Fprintln(a.Out, "已取消恢复。")
				return
			}
			if err := a.RestoreWithPassword(ctx, filePath, pw); err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, "面板数据与业务配置已恢复并重启服务")
			}
		default:
			fmt.Fprintln(a.Out, "已取消。")
		}
	case "20":
		fmt.Fprint(a.Out, "请选择更新通道 [1=stable 稳定版(默认) / 2=beta 预览版]: ")
		chSel, _ := readLine(reader)
		ch := "stable"
		if strings.TrimSpace(chSel) == "2" {
			ch = "beta"
		}
		res, err := a.CheckUpdate(ctx, ch, "")
		if err != nil {
			printErr(a.Out, err)
			return
		}
		if !res.HasUpdate {
			printOK(a.Out, fmt.Sprintf("当前版本 v%s 已是 %s 通道最新版本", res.CurrentVersion, res.Channel))
			return
		}
		fmt.Fprintf(a.Out, "发现新版本 v%s (当前 v%s):\n%s\n", res.LatestVersion, res.CurrentVersion, res.Notes)
		if strings.TrimSpace(res.Asset.Minisig) != "" {
			fmt.Fprint(a.Out, "确认校验 SHA-256 与 Minisign 签名并自动升级吗？[y/N]: ")
		} else {
			fmt.Fprint(a.Out, "确认通过 HTTPS 校验 SHA-256 并自动升级吗？[y/N]: ")
		}
		ans, _ := readLine(reader)
		if !strings.EqualFold(strings.TrimSpace(ans), "y") {
			fmt.Fprintln(a.Out, "已取消更新。")
			return
		}
		if err := a.UpdatePanel(ctx, ch, ""); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("已成功升级至 v%s", res.LatestVersion))
		}
	case "21":
		cfg, cfgErr := config.Load(a.ConfigPath)
		if cfgErr != nil {
			printErr(a.Out, cfgErr)
			return
		}
		meta, ok := lifecycle.ReadRollbackMeta(cfg.Paths.DataDir)
		if !ok {
			fmt.Fprintln(a.Out, "未检测到可回滚的上一版本二进制 (.prev) 与升级前数据库快照。")
			return
		}
		fmt.Fprintf(a.Out, "检测到上一版本备份 v%s (%s)，确认回滚二进制与升级前数据库请输入 y: ", meta.PreviousVersion, meta.PrevBinaryPath)
		ans, _ := readLine(reader)
		if !strings.EqualFold(strings.TrimSpace(ans), "y") {
			fmt.Fprintln(a.Out, "已取消回滚。")
			return
		}
		if _, err := a.RollbackPanel(ctx); err != nil {
			printErr(a.Out, err)
		} else {
			printOK(a.Out, fmt.Sprintf("已回滚至上一版本 v%s 并重启服务", meta.PreviousVersion))
		}
	case "22":
		fmt.Fprint(a.Out, "多机管理 [1=升级本机为 Master / 2=生成 15m 接入命令 / 3=作为 Agent 加入 Master / 4=退出集群恢复 Standalone]: ")
		sub, _ := readLine(reader)
		switch strings.TrimSpace(sub) {
		case "1":
			if err := a.PromoteToMaster(ctx); err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, "已升级为 Master 主控节点并初始化内置集群 CA")
			}
		case "2":
			cmdStr, err := a.CreateJoinTokenCLI(ctx, "cli-menu")
			if err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, "15 分钟一次性接入命令已生成（请在受控机器执行）:")
				fmt.Fprintln(a.Out, "  "+cmdStr)
			}
		case "3":
			fmt.Fprint(a.Out, "请输入 Master 访问地址 (含安全入口，如 https://1.2.3.4:9800/entry): ")
			mURL, _ := readLine(reader)
			fmt.Fprint(a.Out, "请输入一次性接入 Token: ")
			tok, _ := readLine(reader)
			fmt.Fprint(a.Out, "Master 是否使用自签证书 (--insecure)？[y/N]: ")
			insecAns, _ := readLine(reader)
			insec := strings.EqualFold(strings.TrimSpace(insecAns), "y")
			res, err := a.NodeJoin(ctx, mURL, tok, insec)
			if err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, fmt.Sprintf("已成功接入 Master！分配节点 ID: %s", res.NodeID))
			}
		case "4":
			fmt.Fprint(a.Out, "确认退出 Master 集群并恢复本机为 Standalone 独立面板吗？[y/N]: ")
			ans, _ := readLine(reader)
			if !strings.EqualFold(strings.TrimSpace(ans), "y") {
				return
			}
			if err := a.NodeLeave(ctx); err != nil {
				printErr(a.Out, err)
			} else {
				printOK(a.Out, "已恢复为 Standalone 独立角色并重启面板")
			}
		default:
			fmt.Fprintln(a.Out, "已取消。")
		}
	case "99":
		fmt.Fprint(a.Out, "危险操作：即将进入 ZeroPanel 卸载向导。确认继续请输入 99: ")
		c1, _ := readLine(reader)
		if strings.TrimSpace(c1) != "99" {
			fmt.Fprintln(a.Out, "已取消卸载。")
			return
		}
		fmt.Fprint(a.Out, "请选择卸载模式 [1=仅卸载面板，保留网站/Nginx/Caddy/PHP/数据库继续运行(默认推荐) / 2=连同清理受管业务环境]: ")
		scopeAns, _ := readLine(reader)
		var removeSites, removeRuntimes, removeApps, purgeAppData bool
		if strings.TrimSpace(scopeAns) == "2" {
			fmt.Fprint(a.Out, "  - 是否停止并删除全部受管网站及网站根目录？[y/N]: ")
			ansSites, _ := readLine(reader)
			removeSites = strings.EqualFold(strings.TrimSpace(ansSites), "y")

			fmt.Fprint(a.Out, "  - 是否停止并卸载 Nginx、Caddy、PHP-FPM 及面板安装的 JDK/Python 环境？[y/N]: ")
			ansRt, _ := readLine(reader)
			removeRuntimes = strings.EqualFold(strings.TrimSpace(ansRt), "y")

			fmt.Fprint(a.Out, "  - 是否停止并卸载受管数据库与中间件 (MySQL/MariaDB/PostgreSQL/Redis 等)？[y/N]: ")
			ansApps, _ := readLine(reader)
			removeApps = strings.EqualFold(strings.TrimSpace(ansApps), "y")

			if removeApps {
				fmt.Fprint(a.Out, "  - 是否连同数据库底层数据目录 (如 /var/lib/mysql，不可恢复) 一并删除？[y/N]: ")
				ansData, _ := readLine(reader)
				purgeAppData = strings.EqualFold(strings.TrimSpace(ansData), "y")
			}

			if removeSites || removeRuntimes || removeApps {
				fmt.Fprint(a.Out, "高危确认：您已勾选停止/删除业务环境或数据，请输入大写 DESTROY 确认执行: ")
				destroyAns, _ := readLine(reader)
				if strings.TrimSpace(destroyAns) != "DESTROY" {
					fmt.Fprintln(a.Out, "确认词不匹配，已安全取消卸载。")
					return
				}
			}
		}
		fmt.Fprint(a.Out, "面板托管的计划任务依赖 zp cron-run，请选择处理方式 [1=保留但注释掉(推荐) / 2=直接删除计划任务]: ")
		cronAns, _ := readLine(reader)
		cronMode := lifecycle.CronCommentOut
		if strings.TrimSpace(cronAns) == "2" {
			cronMode = lifecycle.CronDelete
		}
		fmt.Fprint(a.Out, "是否连同面板数据、日志与系统用户 (/var/lib/zeropanel) 一并彻底删除 (--purge)？[y/N]: ")
		c2, _ := readLine(reader)
		purge := strings.EqualFold(strings.TrimSpace(c2), "y")
		uOpts := lifecycle.UninstallOptions{
			Purge:             purge,
			CronMode:          cronMode,
			RemoveSites:       removeSites,
			RemoveWebRuntimes: removeRuntimes,
			RemoveApps:        removeApps,
			PurgeAppData:      purgeAppData,
		}
		if err := a.UninstallWithFullOptions(ctx, uOpts); err != nil {
			printErr(a.Out, err)
		} else {
			if removeSites || removeRuntimes || removeApps {
				printOK(a.Out, "ZeroPanel 及所选受管业务环境已完成清理卸载。")
			} else {
				printOK(a.Out, "ZeroPanel 已卸载（业务网站与服务保持运行）。")
			}
			os.Exit(0)
		}
	default:
		fmt.Fprintf(a.Out, "无效编号 %q，请重新输入。\n", choice)
	}
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readPasswordOrLine(r *bufio.Reader) string {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		fmt.Println()
		if err == nil {
			return strings.TrimSpace(string(raw))
		}
	}
	line, _ := readLine(r)
	return strings.TrimSpace(line)
}

func printOK(w io.Writer, msg string) {
	fmt.Fprintf(w, "%s %s\n", colorize("32", "✔"), msg)
}

func printErr(w io.Writer, err error) {
	fmt.Fprintf(w, "%s %v\n", colorize("31", "✗"), err)
}
