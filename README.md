# <img src="docs/logo.svg" width="36" height="36" align="top" alt="ZeroPanel Logo" /> ZeroPanel (`zp`)

**ZeroPanel** 是一款面向中小型 Linux 服务器（1C1G 起步）的轻量级、零运行时依赖、默认双进程权限分离的原生服务器管理面板。

单静态二进制（`CGO_ENABLED=0`，含完整前端仅 **19–20 MB**），无需安装 Python、Node.js、Docker 或外部数据库即可直接运行；同时支持 **RHEL/Rocky/Alma**、**Debian/Ubuntu** 与 **Alpine Linux**，并且**停止或卸载面板绝不影响已部署的网站、数据库与计划任务**。

---

## 目录

- [核心亮点](#核心亮点)
- [支持平台与 Alpine 说明](#支持平台与-alpine-说明)
- [架构与双进程权限分离](#架构与双进程权限分离)
- [快速安装与本地体验](#快速安装与本地体验)
- [CLI 数字救援菜单与子命令](#cli-数字救援菜单与子命令)
- [功能矩阵](#功能矩阵)
- [多服务器集群管理 (Master / Agent)](#多服务器集群管理-master--agent)
- [自定义 YAML 应用配方](#自定义-yaml-应用配方)
- [安全设计基线](#安全设计基线)
- [运行时目录结构](#运行时目录结构)
- [源码编译与测试](#源码编译与测试)

---

## 核心亮点

| 维度 | 设计与实现 |
|---|---|
| **极致轻量与按需插件商店** | Go 静态单二进制（内嵌 Vue 3 + Naive UI 前端、纯 Go SQLite 驱动与迁移、应用配方及 CLI），体积 **19–20 MB**（硬上限 ≤ 30 MB）；内置**统一插件商店**（Web 引擎、语言运行时、数据库、Docker、Fail2ban、FTP 未安装时不占内存与侧边栏，安装后自动点亮） |
| **默认双进程权限分离** | 公网暴露面由非特权用户 `zeropanel` 运行的 `zp _gateway` 承载（启用 `PR_SET_NO_NEW_PRIVS`）；`root` 守护进程 `zp serve` (`core`) 仅监听本地 Unix Socket `/run/zeropanel/core.sock` (`0660`)，通过 `SO_PEERCRED` + 30 秒单次防重放 Ed25519 身份令牌鉴权 |
| **固定端口 + 随机安全入口** | 默认监听 `9800` 端口（便于安全组放行）配合安装时随机生成的 10 位安全入口 `/{entry}`；任何未携带正确入口前缀的 UI 或 API 探测请求一律直接返回空 `404` |
| **双一等 Web 引擎 + 统一证书** | **Nginx**（支持官方 `mainline`/`stable`/模块流/系统源）与 **Caddy**（支持 GitHub 官方 SHA-512 校验直装多版本与系统源）同为一等公民，切换前隔离预检语法、异常自动拉起原引擎回滚；统一签发与自动续期 SSL 证书 |
| **OIDC 单点登录 + 原生 MCP** | 纯标准库内置 **OIDC 1.0 + PKCE (`S256`)** 单点登录（兼容 Authentik、Authelia、Keycloak、Pocket ID、Google、Entra ID 等）；原生内置零依赖 **MCP (Model Context Protocol)** 服务端与 `zp mcp` 桥接，支持 Claude Code / Cursor 等 AI Agent 按 `mcp:read`（只读巡检）或 `mcp:ops`（受控运维）管理单机或集群 |
| **全栈分栏建站与用户隔离** | 网站管理按 **PHP 项目 / Java 项目 / Python 项目 / 反向代理 / 纯静态站** 独立分栏；每站点默认独立 `zp_<site>` 低权限账号（PHP 独立 `ondemand` FPM 池，Java/Python 独立 `systemd`/`OpenRC` 服务），支持跳过符号链接的目录权限预览与一键修复 |
| **动态多版本语言运行时** | PHP 支持 `7.4`–`8.4` 多版本并存；Java 与 Python 不写死固定版本，支持**本机全盘自动扫描 + Eclipse Adoptium (Temurin) 任意版本在线校验直装 + 系统源实时查询 + 自定义本地路径/归档导入**（兼容 Oracle JDK、GraalVM、Dragonwell、Conda 等） |
| **声明式多版本应用配方** | 基于 YAML + `text/template` 构建中间件应用商店，内置 **PostgreSQL（17/16/15/14）**、**MariaDB（11.4/10.11/10.6 LTS）**、**MySQL（8.4/8.0/5.7）**、**Redis（7.4/7.2/6.2）** 与 Memcached 多版本选择（同时提供兼容 L1 策略的系统自带源选项），支持不改代码动态导入新配方，安装任一步骤失败均按 **LIFO 逆序自动回滚** |
| **面板与业务彻底解耦** | 网站配置落地原生 Nginx/Caddy，Java/Python 应用托管为独立系统级 `systemd`/`OpenRC` 服务（`zp-app-<id>`），计划任务与证书续期写入系统 Cron；面板停止、崩溃甚至 `--purge` 卸载，线上业务均照常运行 |
| **NAT 友好的多机纳管** | 内置集群根 CA 与 15 分钟单次接入令牌；受控端（`agent`）无需开放任何入站端口，主动建立证书鉴权 + WebSocket + `yamux` 多路复用反向隧道，全模块零改动跨节点透明转发 |

---

## 支持平台与 Alpine 说明

### 支持发行版矩阵

| 发行版系列 | 版本要求 | Init 系统 | 包管理器 | 防火墙 / MAC 适配 |
|---|---|---|---|---|
| **RHEL / Rocky / AlmaLinux / CentOS Stream** | 8、9（**明确拒绝已 EOL 的 CentOS 7**） | `systemd` | `dnf` | `firewalld` + `SELinux`（自动管理端口与目录标签） |
| **Debian / Ubuntu** | Debian 11/12+、Ubuntu 20.04+ | `systemd` | `apt` | `ufw` / `nftables` / `iptables` 自动识别 |
| **Alpine Linux** | ≥ 3.18 | `OpenRC` | `apk` | `nftables` / `iptables`（隐藏不适用的 SELinux 项） |

> **支持架构**：`linux/amd64` (`x86_64`)、`linux/arm64` (`aarch64`)。

### Alpine Linux 专项支持与限制说明

Alpine Linux 是 ZeroPanel 的一等支持平台（监控、文件、网页终端、服务、计划任务、防火墙、Nginx、Caddy、MariaDB、PostgreSQL、Redis、多机隧道均可完整使用），但受限于 `musl libc` 与官方仓库策略，存在以下原生边界：

1. **PHP 多版本范围**：Alpine 无 Remi / Sury 等第三方多版本仓库，ZeroPanel 直接使用当前 Alpine 版本官方 `community` 仓库自带的并存包（如 `php82-fpm`、`php83-fpm`、`php84-fpm`），**不支持**已被官方仓库移除的旧版本（如 PHP 7.4 / 8.0），也不会在低配机器上进行高耗时的源码编译。不支持的版本会在界面灰置并说明原因。
2. **数据库选型**：Alpine 官方仓库提供协议完全兼容且更轻量的 **MariaDB**，未提供 Oracle 官方 `mysql-server` 包（应用商店会自动提示引导安装 MariaDB）。
3. **系统日志与 SELinux**：Alpine 无 `journald` 与 `SELinux`，服务日志自动回退读取 `/var/log/` 日志文件，界面自动隐藏 SELinux 开关。

---

## 架构与双进程权限分离

```mermaid
flowchart LR
  Browser["管理员浏览器"] -->|"HTTPS :9800/{entry}"| GW["zp _gateway (非特权用户 zeropanel)"]
  GW -->|"1. POST /_auth/check (core.sock)"| Core["zp serve / Core (root)"]
  Core -->|"2. 签发 30s 单次 Ed25519 身份令牌"| GW
  GW -->|"3. 携带 X-ZP-Identity-Token 转发"| Core
  CLI["SSH 执行 sudo zp"] -->|"SO_PEERCRED uid=0 免密管理"| Core
  AgentGW["远程 Agent zp _gateway"] -->|"证书鉴权 + WS + yamux 反向隧道"| GW
```

- **权限边界**：`zp _gateway` 无权读取 `/var/lib/zeropanel/panel.db`、`secret.key` 与 `identity.key`（均为 `0600 root:root`）。即使公网暴露的 `gateway` 被攻破，攻击者也无法直接读取数据库密文或在无合法会话的情况下伪造 `core` 签名令牌。
- **60 秒防锁死自动回滚**：在 Web 端修改监听地址、端口、安全入口、TLS 模式或 IP 白名单后，新配置立即热重载生效并启动 **60 秒确认倒计时**（持久化防崩溃快照）；若不慎配置错误导致无法访问，超时后自动恢复旧配置。

---

## 快速安装与本地体验

### 1. Linux 服务器一键安装（交互式向导 + `-y` 无人值守双模式）

交互式向导安装（自动连接 `/dev/tty` 逐步引导配置数据目录、端口、安全入口、管理员用户名与无回显密码，直接按回车即采用安全随机默认值）：

```sh
curl -fsSL https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh | sudo sh
```

无人值守全自动安装（加 `-y` 跳过提问，默认自动生成随机用户名 `zp_xxxxxx`、16 位随机密码与 10 位安全入口，也可按需附加参数）：

```sh
curl -fsSL https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh | sudo sh -s -- -y --port 9900 --username thek
```

安装完成后，可在「面板与安全设置 -> 管理员账号与密码」中随时修改管理员用户名与密码，也可配置 TOTP 双因素认证或 OIDC 单点登录；紧急故障时在 SSH 终端输入 `sudo zp` 打开数字救援菜单即可恢复。

### 2. 本地非 Root 开发体验（Linux / macOS）

在不具备 `root` 权限或非 Linux 开发机上，可通过 `--dev` 模式在隔离目录启动完整面板：

```sh
# 构建前端与当前平台二进制
make all

# 初始化本地开发环境
./bin/zp setup --dev \
  --config ./.devdata/config.toml \
  --data-dir ./.devdata/data \
  --log-dir ./.devdata/log \
  --run-dir /tmp/zp-dev-run \
  --port 9800 \
  --password 'DevPassword#2026'

# 启动 Core + Gateway 双进程服务
./bin/zp serve --config ./.devdata/config.toml
```

---

## CLI 数字救援菜单与子命令

直接执行 `sudo zp`（不带参数）进入双栏对齐的逐行数字菜单（兼容串口控制台、网页 VNC 与 `busybox`，支持 `NO_COLOR` 及根据 `LANG` 自动切换中英文）：

```text
============== ZeroPanel 管理工具 v0.1.0 ==============
 状态: ● 运行中   地址: https://203.0.113.10:9800/a8f3k2x9q7
 节点: standalone  系统: Rocky Linux 9.4 (systemd)
=======================================================
 (1) 启动面板            (8)  修改面板端口
 (2) 停止面板            (9)  修改安全入口
 (3) 重启面板            (10) 清空IP白名单
 (4) 查看面板信息        (11) 关闭双因素认证
 (5) 修改管理员密码      (12) 开/关安全模式
 (6) 修改管理员用户名    (13) 查看面板日志
 (7) 修复/自检面板       (14) 备份/恢复面板数据
-------------------------------------------------------
 (20) 更新面板           (22) 多机管理(加入/退出)
 (21) 回滚到上一版本     (99) 卸载面板
 (0)  退出               (15) 关闭OIDC单点登录
=======================================================
```

供脚本与自动化使用的等价子命令（与交互菜单共用同一套底层实现）：

| 命令 | 说明 |
|---|---|
| `zp start \| stop \| restart` | 启动、停止、重启面板系统服务 |
| `zp info` | 查看运行状态、PID、角色与完整安全入口 URL |
| `zp passwd [新密码 \| --random]` | 重置管理员密码（面板停止时亦可离线直接修改 SQLite） |
| `zp username <新用户名>` | 修改管理员用户名 |
| `zp port <1-65535>` | 修改面板监听端口并同步防火墙与 SELinux 放行规则 |
| `zp entry [路径 \| --random]` | 修改或重新随机生成安全入口前缀 |
| `zp whitelist clear` | 一键清空 IP 访问白名单（防误封锁救援） |
| `zp 2fa off` | 紧急关闭管理员 TOTP 双因素认证 |
| `zp oidc off` | 紧急关闭 OIDC 单点登录并恢复本地管理员密码登录 |
| `zp mcp [--url URL --api-key KEY]` | 启动原生 Model Context Protocol (MCP) 标准输入输出桥接供本地 AI Agent 调用 |
| `zp safe-mode [on\|off]` | 开启/关闭仅本机监听安全模式（配合 `ssh -L` 隧道访问） |
| `zp doctor [--fix]` | 自检服务一致性、文件 `0600` 权限、SQLite 完整性、证书有效期与 PHP/Java/Python 站点目录归属，加 `--fix` 自动修复 |
| `zp logs [-n 60]` | 查看面板最近运行日志 |
| `zp backup [--password <密码>] [--keep N]` | 生成包含 `VACUUM INTO` 快照、`secret.key` 与全部证书的一致性备份包（可选加密与份数轮转） |
| `zp restore [--password <密码>] <备份包>` | 校验并恢复面板备份，同时自动重新渲染 Web 服务器、PHP 池、Java/Python 守护服务与系统 Cron |
| `zp update [--channel stable\|beta] [--check]` | 强制校验 SHA-256 与内置 Minisign 签名执行原子自更新（30s 健康检查不过自动回滚） |
| `zp rollback` | 手动回滚至上一版本二进制（`.prev`）及升级前数据库快照 |
| `zp node <master \| token \| join \| leave>` | 多服务器主控升级、生成 15m 接入命令、加入集群与退出恢复独立模式 |
| `zp uninstall -y [--purge] [--cron comment\|delete] [--remove-sites] [--remove-runtimes] [--remove-apps] [--purge-app-data] [--purge-all]` | 卸载面板（默认仅卸载面板并保留网站/Nginx/Caddy/PHP/数据库继续运行；退租或重置机器时可加 `--remove-*` 或 `--purge-all` 一并停止并清理业务环境） |

---

## 功能矩阵

- **系统概览与交互式历史监控**：CPU、内存、磁盘、负载与实时上下行速率；打开概览页按 5 秒 WebSocket 推送，后台每分钟聚合写入 SQLite 并保留 30 天趋势图（支持鼠标悬浮十字准星对齐与任意时间点精确数值查看）。
- **统一插件商店与动态侧边栏**：集中纳管 Nginx、Caddy、PHP、Java、Python、MariaDB、MySQL、PostgreSQL、Redis、Memcached、Docker、Fail2ban 与 FTP 服务；未安装插件自动收起侧边栏入口、零内存空转，安装后自动点亮对应管理模块。
- **网站与 SSL 证书管理**：原生支持静态站点、PHP 动态站点、**Java 应用项目**（JAR / Spring Boot，默认小内存友好 `-Xms128m -Xmx512m` 堆保护）、**Python 应用项目**（`uvicorn` ASGI / `gunicorn` WSGI / 脚本直启，支持一键构建 `.venv` 并安装 `requirements.txt`）以及通用反向代理；Nginx / Caddy 切换前隔离预检语法并支持异常自动拉起原引擎回滚；支持 Let's Encrypt HTTP-01 / DNS-01（Cloudflare / Webhook）自动签发、自定义 PEM 导入与自签测试证书。
- **多语言动态运行时（PHP / JDK / Python）**：支持按需安装多个 PHP 版本、管理预编译扩展与 `99-zeropanel.ini` 覆盖项；Java / Python 页签内置**动态多版本管理器**——自动扫描本机全部已装环境，支持从 Eclipse Adoptium 实时拉取任意版本 OpenJDK（`8 / 11 / 17 / 21 / 25...`，区分轻量 `JRE` 与完整 `JDK`，Alpine 自动匹配 `musl` 包并校验 SHA-256）、实时查询系统源并存包、绑定自定义本地 `JAVA_HOME`/解释器目录或下载任意 `.tar.gz` 镜像归档。
- **数据库与应用商店**：支持按需选择大版本部署 MariaDB（`11.4 / 10.11 / 10.6`）、MySQL（`8.4 / 8.0 / 5.7`）、PostgreSQL（`17 / 16 / 15 / 14`）与 Redis（`7.4 / 7.2 / 6.2`）（安装后自动锁定已装大版本保护表空间）；支持创建数据库与专属授权账号、轮换/查看加密密码、导出/导入 `.sql.gz` 备份，以及调优/清空 Redis 缓存。
- **轻量可选 Docker 与 Compose 容器管理**：未安装时零后台资源占用，可按发行版一键安装 Docker Engine + Compose 插件；通过本机 Unix Socket 原生 HTTP API（零重型 SDK 膨胀）管理容器生命周期、日志、即时资源指标、交互式 `docker exec` 网页终端、Compose 编排栈、本地镜像、自定义网络与存储卷，默认启用 `live-restore` 容器热保活与 `50m × 3` 日志轮转防爆盘保护，并支持通过多机隧道跨节点透明管理远端容器。
- **文件管理器与网页终端**：支持目录浏览、在线代码编辑、分片上传下载、纯 Go 流式压缩/解压（内置防 Zip-Slip / Tar-Slip 路径穿越校验）、权限修改，以及基于 `pty` + `xterm.js` 二进制帧的网页终端（支持空闲超时与会话审计）。
- **系统服务、进程端口、计划任务、防火墙、Fail2ban 与 FTP**：统一适配 `systemd` / `OpenRC` 服务启停与日志；查看进程与监听端口占用；管理写入系统 Cron 的定时任务及超时控制；防火墙支持 `TCP` / `UDP` / `TCP+UDP` 双协议规则及按发行版一键安装切换 `ufw` / `firewalld` / `nftables` / `iptables`（自带 SSH 与面板端口防锁死预放行）；可选安装 **Fail2ban**（SSH 防爆破策略、封禁榜单与手动加黑/解封）及 **FTP (`vsftpd`)**（虚拟目录隔离账号、`chroot` 安全校验与显式 FTPS 加密）。
- **AI Agent (MCP) 与 OIDC 单点登录**：内置零依赖 Streamable HTTP MCP 端点（`POST /{entry}/api/v1/mcp`）与 `zp mcp` 本地 Stdio 桥接，提供 `mcp:read`（只读巡检，屏蔽写操作与敏感密钥文件）与 `mcp:ops`（受控运维，屏蔽卸载/改密高危操作）分级授权与独立审计；内置标准 OIDC 单点登录（`RS256/PS256/ES256/EdDSA` 验签、账号/组白名单与纯 SSO 模式）。
- **网站可用性监控**在侧栏「应用与建站」分组下提供独立入口，可添加公网和内网 HTTP(S) 监控目标。主控和所有已纳管节点每分钟从各自网络发出请求，并使用节点探测进程配置的代理环境变量。最终 HTTP 2xx 为成功。仅当失败节点严格超过总节点数一半时告警。未返回探测结果的节点计入总数，结果显示为未知。页面以色块展示最近 24 轮的请求记录，点击色块可查看该轮各节点的结果、状态码和耗时。外部通知渠道需订阅「网站可用性故障 / 恢复」。
- **多渠道通知与主动告警中心**：零外部 SDK 内置 **WxPusher 微信推送**、Telegram Bot、飞书、钉钉、企业微信、Bark、Server酱（Turbo / Server酱³）、Gotify、SMTP 邮件与通用 Webhook 共 10 种推送渠道（密钥均由 `secret.key` 加密存储）；支持 CPU/内存持续超标与恢复通知、磁盘告警、SSL 证书到期/续期异常、计划任务失败、备份状态、防爆破锁定与多机节点离线告警，并配备顶栏站内未读消息抽屉。

---

## 多服务器集群管理 (Master / Agent)

ZeroPanel 使用同一个 `zp` 二进制支持三种节点角色（`standalone`、`master`、`agent`）：

1. **升级主控节点（Master）**：在 Web 端「多机节点集群」页签点击「升级为 Master 主控节点」，或在终端执行：
   ```sh
   sudo zp node master
   ```
2. **生成 15 分钟一次性接入命令**：在 Web 端点击「+ 接入新 Agent 节点」（支持预设节点显示别名），或在 Master 终端执行：
   ```sh
   sudo zp node token --note "香港边缘-01"
   ```
3. **受控端一键接入（支持全新裸机免预装 / 已装节点双模式）**：
   - **全新裸机一键下载安装并直接以 Agent 接入（推荐，无需预先运行单机安装）**：
     ```sh
     curl -fsSL https://raw.githubusercontent.com/NotPeppa/ZeroPanel/main/scripts/install.sh | sudo sh -s -- join https://master-ip:9800/a8f3k2x9q7 --token <TOKEN>
     ```
   - **已安装 ZeroPanel 的服务器直接接入**：
     ```sh
     sudo zp node join https://master-ip:9800/a8f3k2x9q7 --token <TOKEN>
     ```
   接入后 Agent 自动补齐权限隔离账号与本地密钥库、关闭自身公网 Web 端口（被控端无需开放任何入站防火墙端口），由非特权 `zp _gateway` 向 Master 建立证书鉴权 + WebSocket + `yamux` 反向长连接（断线指数退避重连）。在 Master 顶栏切换节点即可透明管理该机器的全部模块，并支持按节点配置显示别名与独立资源告警阈值。
4. **移除或退出集群**：Master 端可随时吊销节点证书并断开连接；受控端执行 `sudo zp node leave` 即可恢复为独立的 `standalone` 面板。

---

## 自定义 YAML 应用配方

除内置配方外，可将自定义 `.yaml` 配方放入 `/var/lib/zeropanel/recipes/`（或直接在 Web 端「应用安装与配方仓库 -> 导入自定义 YAML 配方」粘贴导入），无需修改任何 Go 代码：

```yaml
id: redis
name: Redis
version: "7.2"
category: cache
params:
  - key: db_version
    label: 安装版本
    default: "7.2"
    immutable: true
    options:
      - { value: "7.4", label: "Redis 7.4 (最新特性版 · 官方源)" }
      - { value: "7.2", label: "Redis 7.2 LTS (主流稳定版 · 官方源)" }
      - { value: "6.2", label: "Redis 6.2 (经典兼容版)" }
      - { value: "distro", label: "系统自带默认版 (免外部仓库 · 兼容 L1 模式)" }
  - key: bind
    default: "127.0.0.1"
  - key: port
    default: "6379"
  - key: password
    generate: random(24)
    secret: true
sources:
  - when: { distro: alpine }
    type: pkg
    packages: [redis]
    service: redis
    config_path: /etc/redis.conf
  - when: { family: rhel, version: ">=8", params: { db_version: "!=distro" } }
    type: pkg
    repos: [redis-official]
    packages: [redis]
    service: redis
    config_path: /etc/redis/redis.conf
  - when: { family: debian, params: { db_version: distro } }
    type: pkg
    packages: [redis-server]
    service: redis-server
    config_path: /etc/redis/redis.conf
config:
  template: redis.conf.tmpl
  mode: "0640"
selinux:
  ports: [{ port: "{{.port}}", type: redis_port_t }]
health:
  tcp: "{{.bind}}:{{.port}}"
  timeout: 30s
uninstall:
  keep_data_by_default: true
```

---

## 安全设计基线

- **认证与会话安全**：密码采用 `Argon2id` 哈希存储；支持 TOTP 2FA 与 8 个单次恢复码；登录接口具备 Gateway 粗粒度限流 + Core 按 IP/账号指数退避限流；Cookie 强制 `HttpOnly` + `SameSite=Strict`；写操作强制校验 `X-CSRF-Token`；WebSocket 强制校验同源 `Origin`。
- **敏感操作二次验证**：打开网页终端、修改密码、配置 2FA、签发/吊销 API Key、修改面板安全设置、备份下载/恢复、版本更新/回滚、多机角色变更与卸载面板，均要求最近 **10 分钟内**完成过密码/2FA 二次验证（`REVERIFY_REQUIRED`）。
- **软件源三级信任分级（L1–L3）**：
  - **L1（发行版官方源）** 与 **L2（软件上游官方源，如 `nginx.org`、`Caddy`、`PGDG`、`MariaDB`、`MySQL`、`Redis`、`Docker CE`）** 默认信任；
  - **L3（社区第三方源，如 `EPEL`、`Remi`、`Sury`）** 首次启用前必须经管理员显式确认，且内置锁定 GPG 公钥指纹；支持一键开启 `distro_only`（仅使用发行版自带软件源）合规模式。
- **严禁危险网站运行用户**：Core 层硬性禁止 PHP / Java / Python 网站使用 `root`、`nginx`、`www-data`、`caddy`、`zeropanel` 或非面板创建的 `UID < 1000` 系统账号，任何接口均无法绕过。
- **零 Shell 拼接与主密钥派生加密**：外部命令统一通过参数数组执行，数据库凭据通过环境变量或标准输入传递（不暴露于 `/proc/<pid>/cmdline`）；数据库密码、DNS API Token、TOTP 密钥均使用 `secret.key` 按用途派生的 `AES-256-GCM` 密文存储。

---

## 运行时目录结构

```text
/usr/local/bin/zp                 # 唯一静态二进制（升级时自动保留 zp.prev 用于回滚）
/etc/zeropanel/config.toml        # 启动引导配置（端口、安全入口、TLS 模式、节点角色）
/var/lib/zeropanel/               # 核心数据目录
  ├── panel.db                    # SQLite 主数据库 (WAL 模式, 0600 root)
  ├── secret.key                  # AES-256-GCM 派生主密钥 (0600 root，备份必含)
  ├── identity.key                # Ed25519 内部身份令牌签名私钥 (0600 root)
  ├── tls/                        # 面板 HTTPS 证书与多机集群 CA / Agent 隧道证书
  ├── certs/                      # 统一签发托管的网站 SSL 证书
  ├── acme-webroot/               # Let's Encrypt HTTP-01 验证目录
  ├── backups/                    # 面板完整备份归档 (.tar.gz / .tar.gz.enc)
  ├── db_backups/                 # 关系型数据库导出备份 (.sql.gz)
  └── recipes/                    # 自定义/扩展 YAML 应用配方目录
/var/log/zeropanel/
  ├── panel.log                   # 内置大小轮转的面板日志
  └── tasks/<task-id>.log         # 异步安装、签发与备份任务输出日志
/run/zeropanel/
  ├── core.sock                   # Core 特权通信 Socket (root:zeropanel 0660)
  └── php/site-<id>.sock          # 各 PHP 站点独立的 FPM Unix Socket
/etc/default/zp-app-<id>          # 各 Java/Python 站点的独立环境变量文件 (0600，面板卸载仍保留)
/var/log/zp-apps/site-<id>.log    # 各 Java/Python 站点的标准输出与错误日志 (面板卸载仍保留)
/usr/local/lib/zp-runtimes/       # 面板在线拉取安装的各版本 JDK / Python 独立目录 (面板卸载仍保留)
```

---

## 源码编译与测试

环境要求：**Go ≥ 1.24**、**Node.js ≥ 20**、**pnpm ≥ 9**。

```sh
# 1. 构建前端静态资源并编译当前宿主平台二进制 (输出至 bin/zp)
make all

# 2. 交叉编译 Linux amd64 与 arm64 纯静态二进制，并自动校验 ≤ 30MB 体积红线
make build-linux

# 3. 执行 go vet 静态检查与全套单元测试 + M1~M9 端到端集成测试
make test
```

更详尽的模块架构、协议细节与威胁模型分析请参阅 [docs/design.md](docs/design.md)。
