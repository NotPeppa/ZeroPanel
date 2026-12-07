# ZeroPanel 设计文档

> 状态：草案 v0.8 ｜ 更新日期：2026-12-06 ｜ 变更记录见 §19

---

## 1. 概述

ZeroPanel 是一个轻量级 Linux 服务器管理面板，定位类似宝塔、1Panel，但更轻、更透明：

- **单二进制、零运行时依赖**：前端、数据库、CLI、守护进程全部集成在一个静态可执行文件 `zp` 中。
- **以原生安装为主**：通过发行版包管理器或官方静态二进制安装软件，Docker 仅作为可选模块。
- **面板与业务解耦**：面板停止、崩溃或卸载，都不影响已部署的网站、数据库、计划任务。
- **默认权限分离**：直接面向网络的进程不以 root 运行。
- **多服务器可扩展**：同一个二进制可以运行为单机、主控或被控节点。

### 1.1 设计原则

1. **轻量优先**：任何新增依赖都要论证必要性；能用 Go 标准库实现的就不引入外部命令。
2. **管理而非托管**：面板只负责调用 API、生成配置、调用系统工具，不把 Web 服务器等业务进程嵌入自身。
3. **数据库是唯一事实来源**：面板管理的对象（网站、PHP、计划任务等）以 SQLite 为准，渲染为系统配置文件；配置可以从数据库幂等地重新生成。
4. **可救援**：任何把自己锁在门外的情况，都能通过 SSH + `zp` 菜单恢复。
5. **平台差异内聚**：发行版差异只存在于平台适配层，上层模块不感知。
6. **最小权限**：解析网络输入的代码不持有 root 权限；鉴权只由特权核心进程完成。

### 1.2 轻量指标（硬约束，写进 CI 检查）

| 指标 | 目标 |
|---|---|
| 二进制体积（含前端） | ≤ 30 MB |
| 空闲常驻内存（RSS，core + gateway 合计） | ≤ 60 MB |
| 空闲 CPU | ≈ 0（没有页面打开时不做高频采样） |
| 安装耗时 | ≤ 10 秒（不含下载） |
| 运行时依赖 | 只需要 init 系统（systemd / OpenRC） |

### 1.3 非目标

- 不做多租户或代理商（reseller）主机系统
- 不做邮件服务器套件
- 不支持 Windows / macOS 服务器
- v1 不内置 WAF
- 不以 Docker 为中心（Docker 只是可选模块）

---

## 2. 支持平台

| 发行版 | 版本 | init | 包管理 | 默认防火墙 | 安全模块 |
|---|---|---|---|---|---|
| Rocky / AlmaLinux / RHEL | 8、9 | systemd | dnf | firewalld | **SELinux（默认开启）** |
| CentOS Stream | 9 | systemd | dnf | firewalld | SELinux |
| Alpine | ≥ 3.18 | **OpenRC** | apk | iptables / nftables（awall） | 无 |
| Debian | 11、12 | systemd | apt | nftables / 无 | 无（AppArmor 可选） |
| Ubuntu | 20.04、22.04、24.04 | systemd | apt | ufw | AppArmor |

- **CPU 架构**：`amd64`、`arm64`（`armv7` 视需求再加）。
- **明确不支持 CentOS 7**：已停止维护（EOL）。
- **Alpine 的功能限制**统一列在 §16。

---

## 3. 技术选型

| 层 | 选型 | 说明 |
|---|---|---|
| 后端语言 | Go（≥ 1.22） | `CGO_ENABLED=0` 编译成纯静态二进制，可同时运行在 glibc 和 musl 上 |
| HTTP | 标准库 `net/http` | Go 1.22 起自带方法和路径参数路由；`httputil.ReverseProxy` 用于 gateway 向 core 转发请求 |
| WebSocket | `github.com/coder/websocket` | 用于终端、日志、实时监控、节点隧道 |
| 数据库 | SQLite，驱动用 `modernc.org/sqlite` | 纯 Go 实现，不需要 CGO |
| 系统信息 | `github.com/shirou/gopsutil/v4` | 采集 CPU、内存、磁盘、网络、进程信息 |
| 终端 | `github.com/creack/pty` + 前端 xterm.js | |
| 证书 | `github.com/go-acme/lego/v4` | 支持 HTTP-01 / DNS-01，统一为 Nginx 和 Caddy 签发证书 |
| 多路复用 | `github.com/hashicorp/yamux` | 在节点隧道上复用多条流 |
| 签名 | Ed25519（标准库） | 用于内部身份令牌 |
| 配置文件 | TOML（`github.com/pelletier/go-toml/v2`） | |
| CLI 交互 | `fmt` + `bufio`，`golang.org/x/term`（隐藏密码输入），`go-runewidth`（计算中文对齐） | 不使用全屏 TUI 库 |
| 前端 | **Vue 3 + Vite + TypeScript + Naive UI**（已确定） | 构建产物通过 `go:embed` 嵌入二进制 |
| Web 服务器 | **Nginx 和 Caddy 都是一等支持** | 每个节点二选一，详见 §9.2 |
| PHP | 多版本共存 | RHEL 系用 Remi 仓库，Debian/Ubuntu 用 Sury 仓库，Alpine 有限支持，详见 §9.3 |

---

## 4. 总体架构

```mermaid
flowchart TB
  UI["浏览器 Web UI"] -->|"HTTPS / WSS :9800"| GW
  CLI["zp 交互菜单 (root)"] -->|"core.sock"| CORE
  subgraph ZP["zeropanel 服务"]
    GW["gateway (uid=zeropanel): TLS / 安全入口 / 限流 / 静态资源 / 反向代理 / 隧道"]
    CORE["core (root): 鉴权 / 审计 / 模块 / 任务 / 平台适配"]
    GW -->|"core.sock (Unix socket)"| CORE
    CORE --> STORE[("SQLite")]
  end
  CORE --> OS["systemd/OpenRC, dnf/apk/apt, firewalld/nftables, SELinux"]
  CORE --> WEB["Nginx / Caddy"]
  CORE --> PHP["php-fpm (多版本)"]
  GW -->|"yamux 隧道 (mTLS)"| AGENT["远程 agent 节点"]
```

整体是一个**模块化单体**：所有功能编译进同一个二进制，按 Go package 划分模块。运行时拆成两个进程（core 和 gateway），见 §5。

---

## 5. 进程模型与权限分离

### 5.1 结构

```
zp serve                     ← init 系统启动，root 身份运行，即 "core"
 ├─ 持有 panel.db / secret.key / identity.key（均为 0600 root）
 ├─ 执行所有系统操作、任务、pty、文件读写
 ├─ 监听 /run/zeropanel/core.sock（root:zeropanel 0660）
 ├─ 绑定面板端口，把监听 fd 交给 gateway（因此端口小于 1024 也无需额外授权）
 └─ 启动并监督子进程 ↓
     zp _gateway             ← uid/gid=zeropanel，即 "gateway"
      ├─ TLS 终止、安全入口校验、请求大小限制、登录限流
      ├─ 提供嵌入的 SPA 静态资源
      ├─ 把 API / WS 请求反向代理到 core.sock
      └─ master：隧道服务端；agent：隧道客户端
```

### 5.2 规则

1. **gateway 不做鉴权决策，也不持有业务机密。** 它只持有面板 TLS 私钥，以及多机模式下的节点 mTLS 私钥；读不到 `panel.db`。
2. **登录和会话完全在 core 中处理。** gateway 只负责把用户名、密码、TOTP 原样转交给 core。core 校验通过后签发会话令牌（256 位随机数，数据库中只存哈希值）。
3. **每个请求都要过鉴权子请求**（与 nginx 的 `auth_request` 类似）：
   1. gateway 调用 core 的 `/_auth/check`，带上 Cookie、CSRF 令牌、请求方法、路径、目标节点；
   2. core 校验会话、CSRF 和权限，返回一个**短期身份令牌**（Ed25519 签名，有效期 30 秒，绑定节点 ID 和请求 ID）；
   3. gateway 带着这个令牌，把请求转发给目标节点的 core。目标节点可以是本机，也可以通过隧道到达远程 agent；
   4. 目标 core 校验签名、有效期、节点绑定和请求 ID（防重放）后才执行，并写审计日志。
4. **core 通过 `SO_PEERCRED` 识别调用方：**
   - uid 为 `zeropanel`（gateway）：请求必须带有效的身份令牌；
   - uid 为 0（本机 root 运行的 `zp` 菜单）：视为可信的本地管理员；
   - 其他 uid：拒绝。
5. **敏感操作需要二次验证**：开启终端、修改用户和权限、卸载、恢复备份、修改安全设置等操作，要求最近 10 分钟内重新输入过密码或 TOTP。由 core 校验。
6. **gateway 的进程约束**：core 启动 gateway 时设置 `Credential`（setuid/setgid），清空附加组，开启 `PR_SET_NO_NEW_PRIVS`，只传递监听 fd 和必要的环境变量。
7. **文件上传和下载**由 gateway 以流的形式转发给 core，由 core 以 root 身份读写文件，gateway 不落地临时文件。
8. **异常处理**：gateway 崩溃时由 core 立即重新拉起；core 崩溃时由 init 系统重启整个服务。

### 5.3 收益与边界

| gateway 被攻破后 | 结果 |
|---|---|
| 想直接执行特权操作 | ❌ 没有有效会话就拿不到身份令牌，core 会拒绝 |
| 读取数据库、密钥 | ❌ 文件权限不允许 |
| 窃取之后登录用户的会话 | ⚠️ 有可能。二次验证和会话绑定 IP 可以缓解，但无法完全杜绝 |

它防不住的是 **core 内部的逻辑漏洞**，例如命令注入、文件管理的路径穿越。这些需要靠 core 中统一的命令执行封装（禁止拼接 shell 命令）、路径规范化，以及代码审计来解决。

**代价**：多一个进程（约 10–15 MB 内存），以及一层 Unix socket 转发（延迟可以忽略）。

---

## 6. 运行时文件布局

```
/usr/local/bin/zp                 # 唯一的二进制
/etc/zeropanel/config.toml        # 启动配置（见 §10.1）
/var/lib/zeropanel/               # 0700 root
  ├── panel.db                    # SQLite 主库
  ├── secret.key                  # 主密钥，用于加密数据库中的敏感字段
  ├── identity.key                # Ed25519 身份签名私钥
  ├── tls/                        # 面板自身的证书（gateway 可读）
  ├── certs/                      # 网站证书（lego 存储）
  ├── acme-webroot/               # HTTP-01 验证目录（Web 服务器可读）
  ├── backups/                    # 面板数据备份
  ├── recipes/                    # 应用配方缓存
  └── bin/zp.prev                 # 上一版本二进制，用于回滚
/var/log/zeropanel/
  ├── panel.log                   # 面板日志（内置轮转）
  ├── tasks/<task-id>.log         # 任务日志
  └── cron/<job-id>.log           # 计划任务输出
/run/zeropanel/core.sock          # core 的 API socket（root:zeropanel 0660）
```

- **系统用户**：`zeropanel`（gateway 使用，nologin、无家目录）。
- **网站用户**：默认每个 PHP 网站一个 `zp_<site>` 用户，也可以多个网站共用一个用户（见 §9.3.1）。卸载面板时网站用户不会被删除。

---

## 7. 代码结构

```
cmd/zp/                 # main 入口：分发到菜单、子命令、serve 或 _gateway
internal/
  app/                  # core 启动编排、依赖装配、gateway 的监督与重启
  gateway/              # gateway：TLS、安全入口、静态资源、反向代理、限流
  ipc/                  # core.sock 协议、SO_PEERCRED 校验、身份令牌签发与校验
  cli/                  # 交互菜单 + 子命令（共用 action 函数）
  config/               # config.toml 读写与校验
  server/               # core 端的 HTTP 路由与中间件
  auth/                 # 用户、会话、2FA、二次验证、API Key
  audit/                # 审计日志
  task/                 # 异步任务系统
  node/                 # 节点注册、本地/远程路由、隧道
  module/
    monitor/  files/  terminal/  service/  process/  cron/
    website/  cert/  php/  firewall/  database/  appstore/  docker/  settings/
  webserver/            # WebServer 接口
    nginx/  caddy/
  system/               # 平台适配层
    detect.go
    exec/               # 统一的命令执行（参数数组，禁止拼接 shell）
    pkg/  svc/  fw/  mac/  cron/  user/
  store/                # SQLite 访问、迁移（迁移 SQL 通过 embed 打包）
  updater/              # 自更新与回滚
  backup/               # 面板数据备份与恢复
  version/              # 版本信息（构建时通过 ldflags 注入）
web/                    # 前端工程
recipes/                # 内置应用配方
scripts/install.sh      # 安装脚本（POSIX sh）
docs/
```

---

## 8. 核心抽象

### 8.1 平台适配层

```go
type Platform interface {
    Info() OSInfo               // 发行版、版本、架构、内核
    Pkg() PkgManager            // dnf / apk / apt
    Service() ServiceManager    // systemd / openrc
    Firewall() Firewall         // firewalld / nftables / iptables / ufw
    MAC() MAC                   // selinux / none
    Cron() CronBackend          // 写入 /etc/cron.d 或 /etc/crontabs/root
    Users() UserManager         // useradd / adduser (busybox)
}

type ServiceManager interface {
    Install(unit ServiceSpec) error     // 根据通用描述生成 systemd unit 或 OpenRC 脚本
    Uninstall(name string) error
    Start(name string) error
    Stop(name string) error
    Restart(name string) error
    Reload(name string) error
    Enable(name string) error
    Disable(name string) error
    Status(name string) (ServiceStatus, error)
    List() ([]ServiceStatus, error)
}

type PkgManager interface {
    Install(ctx context.Context, pkgs []string, out io.Writer) error
    Remove(ctx context.Context, pkgs []string, out io.Writer) error
    IsInstalled(pkg string) (bool, string, error)
    Available(pattern string) ([]PkgInfo, error)   // 例如查询仓库中有哪些 PHP 版本
    EnableRepo(repo RepoSpec) error                 // EPEL、Remi、Sury、nginx.org、Alpine community
}
```

**约束**：
- `system/` 之外的代码**禁止**直接执行 `systemctl`、`rc-service`、`dnf`、`apk`、`firewall-cmd` 等命令。
- 包管理器全局只能有一个操作在执行。由适配层持有互斥锁，并发调用时排队。
- 外部命令统一通过 `system/exec` 调用：参数以数组形式传入，**禁止经过 shell 拼接**；设置超时、使用 `LANG=C`、记录日志，并捕获标准输出和错误输出。

### 8.1.1 软件来源信任分级

所有软件仓库和下载来源都分为三级，每个 `RepoSpec` 和配方里的 `binary` 来源都必须声明自己属于哪一级：

| 级别 | 定义 | 示例 | 默认行为 |
|---|---|---|---|
| **L1 发行版官方** | 系统自带、由发行版团队维护的仓库 | RHEL 系的 BaseOS / AppStream，Debian 的 main / security 源，Ubuntu 的 main / universe 源，Alpine 的 main / community 源 | 直接使用 |
| **L2 上游厂商官方** | 软件作者或厂商自己提供的仓库，或官方发布的二进制 | nginx.org、MariaDB、PostgreSQL（PGDG）、Caddy 官方仓库或二进制 | 直接使用，并在任务日志中写明来源 |
| **L3 社区第三方** | 由个人或社区维护的仓库 | EPEL、Remi、Sury（Ubuntu 上为 `ppa:ondrej/php`）、COPR | **首次启用时必须经用户确认** |

**L3 首次启用的确认流程：**
1. 安装请求发现需要一个尚未获得同意的 L3 仓库时，API 返回 `409 REPO_CONSENT_REQUIRED`，附带仓库名称、维护者、用途和影响说明；
2. 前端弹窗请用户确认。确认后写入 `repo_consents` 表和审计日志，再重新发起请求；
3. 自动化场景可以在请求中显式传入 `accept_repos: ["remi"]`，同样会记入审计日志。

**仓库启用规范：**
- GPG 公钥从固定 URL 下载，**指纹写死在代码里校验**，不匹配就拒绝启用。
- 面板写入的仓库文件都带 `# managed by zeropanel` 标记。
- 面板不会自动删除已经启用的仓库，因为其他软件可能也依赖它。

**全局开关："仅使用发行版软件源"**（设置项 `repo_policy`，取值 `all` 或 `distro_only`，默认 `all`）：
- 开启后只允许使用 L1 来源，L2 仓库、L3 仓库和官方二进制下载都会被拒绝。
- 依赖这些来源的功能在界面上显示为不可用，并说明原因。
- 开启时，已经启用的非 L1 仓库不会被自动删除，但界面会列出它们，供用户自行处理。

开启后受影响的功能：

| 功能 | 影响 |
|---|---|
| PHP 多版本 | RHEL 系只能使用 AppStream 模块，同一时间只有一个版本；Debian/Ubuntu 只能用系统自带的那一个版本；**Alpine 不受影响** |
| Nginx | 使用发行版自带的版本，通常比 nginx.org 旧 |
| MariaDB / PostgreSQL | 使用发行版自带的版本 |
| Caddy | 取决于发行版仓库是否提供，不提供时不可用 |

### 8.2 功能模块

```go
type Module interface {
    ID() string
    // 检测当前平台能否使用本模块，不能用时返回原因（例如"未检测到 Docker"）
    Available(p system.Platform) (ok bool, reason string)
    Register(r *server.NodeRouter)      // 注册节点作用域的路由
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
}
```

前端调用 `/modules` 获取可用模块及不可用原因，并据此动态渲染菜单。

### 8.3 Web 服务器

```go
type WebServer interface {
    ID() string                                    // "nginx" | "caddy"
    Detect() (installed bool, version string, err error)
    Render(sites []Site, php []PHPRuntime) (Bundle, error)   // 从数据库对象渲染出完整配置
    Validate(b Bundle) error                       // nginx -t / caddy validate
    Apply(b Bundle) error                          // 原子替换 + reload，失败自动回滚
}
```

### 8.4 节点

所有与具体机器相关的 API 都挂在 `/api/v1/nodes/{node}/` 下，单机模式下 `node=local`。远程节点的请求通过隧道**原样转发 HTTP**（见 §15），模块代码不需要感知请求来自本地还是远程。

---

## 9. 功能模块

| 模块 | 职责 | 实现要点 |
|---|---|---|
| monitor | 仪表盘、实时与历史监控 | 有页面订阅时，每 5 秒采样一次并推送；后台每分钟聚合写入 SQLite，保留 30 天 |
| files | 文件管理 | 浏览、编辑、分片上传/下载、压缩/解压（Go 实现）、chmod/chown；路径统一规范化 |
| terminal | 网页终端 | pty + WS，xterm.js 前端；需要二次验证；会话空闲超时；可选录制会话 |
| service | 系统服务管理 | 列表、启停、开机自启、查看日志 |
| process | 进程管理 | 列出进程，支持结束进程、查看端口占用 |
| cron | 计划任务 | 写入系统 cron，执行时调用 `zp cron-run <id>`（见 §9.1） |
| website | 网站管理 | 按项目类型独立分栏（PHP 项目、Java 项目、Python 项目、反向代理、纯静态站），内置 JDK / Python 动态多版本管理；由 Nginx 或 Caddy 承载（见 §9.2、§9.3.2） |
| cert | 证书 | lego 统一签发；续期由系统 cron 调用 `zp cert-renew` 完成，不依赖守护进程 |
| php | PHP 运行时 | 多版本安装、扩展管理、`php.ini` 编辑、FPM 池（见 §9.3） |
| firewall | 防火墙 | 端口放行/关闭、IP 黑白名单；自动检测当前在用的防火墙后端 |
| database | 数据库管理 | MySQL/MariaDB、PostgreSQL、Redis：创建库和用户、修改密码、备份恢复 |
| appstore | 应用安装 | 基于声明式配方（§14），内置 MariaDB、MySQL、PostgreSQL、Redis、Memcached 等基础中间件 |
| docker | 容器与 Compose（可选） | 按需启用（未安装时零后台轮询开销），零外部 SDK 直连 `/var/run/docker.sock` 管理容器、Compose 编排栈、镜像、网络、存储卷与交互式终端（见 §9.4） |
| settings | 面板设置 | 入口、域名证书、2FA、会话、白名单、API Key、更新、备份 |

### 9.1 计划任务写入系统 cron

如果面板自己内置调度器，面板一停，所有任务都会跟着停。因此任务写入系统 cron：
- systemd 系发行版写入 `/etc/cron.d/zeropanel`（RHEL 系需确保已安装 cronie）；
- Alpine 写入 `/etc/crontabs/root`，用标记行包住面板管理的区块，不改动用户自己的条目。

每条任务的命令形如 `zp cron-run 42`。证书续期 `zp cert-renew` 也用同样的机制，每天执行一次。

### 9.2 Web 服务器：Nginx 与 Caddy

**选择方式**：
- 每个节点同一时间只能启用一个 Web 服务器，因为两者都要占用 80/443 端口。
- 首次创建网站时让用户二选一，界面默认选中 Nginx（用户最熟悉）。
- 由于数据库是唯一事实来源，以后可以提供"切换 Web 服务器"：用另一个实现把所有网站重新渲染一遍即可。

**Nginx**

| 项目 | 做法 |
|---|---|
| 安装来源 | RHEL 系和 Debian/Ubuntu 使用 nginx.org 官方仓库（版本统一）；Alpine 使用 apk 官方包 |
| 配置目录 | 面板独占 `/etc/nginx/zeropanel/`：`sites/<id>.conf`、`snippets/` |
| 接入方式 | 在 `nginx.conf` 的 `http {}` 块中插入一行 `include /etc/nginx/zeropanel/sites/*.conf;`，只插入一次，并带标记注释 |
| 生效流程 | 渲染到临时目录 → 用 `nginx -t` 校验完整配置 → 原子替换目录 → `reload` → 失败时恢复旧目录并再次 `reload` |
| HTTP-01 验证 | 每个站点的配置都包含 `location ^~ /.well-known/acme-challenge/`，指向 `acme-webroot` |
| 用户手改 | 支持双粒度持久化编辑（均存入数据库并经 `nginx -t` 校验回滚保护）：① 默认「追加配置片段」（嵌入生成的 `server {}` 内，域名/SSL 仍由面板联动维护）；② 高阶「接管整份配置」（直接自由修改整份虚拟主机或 `systemd/OpenRC` 服务单元并持久化，支持随时一键重置回自动模板） |

**Caddy**

| 项目 | 做法 |
|---|---|
| 安装来源 | Alpine 使用 apk；RHEL 系和 Debian/Ubuntu 使用官方仓库或官方静态二进制 |
| 生效流程 | 渲染出完整 JSON → 通过 Admin API（Unix socket）调用 `POST /load` → 同时写入配置文件，保证 Caddy 独立重启也能加载最新配置 → 失败时回滚 |
| 证书 | 为了与 Nginx 保持一致，**由面板的 cert 模块统一签发证书**，Caddy 只负责加载证书文件，面板站点关闭 Caddy 的自动 HTTPS |

统一由面板管理证书的好处：两种 Web 服务器的证书管理界面完全一致；可以用 DNS-01 签发泛域名证书；切换 Web 服务器时证书不用重新签发。

### 9.3 PHP 多版本共存

| 平台 | 来源 | 包名示例 | FPM 服务名 | 可用版本 |
|---|---|---|---|---|
| RHEL 8/9 系 | Remi 仓库（依赖 EPEL） | `php83-php-fpm` | `php83-php-fpm` | 以 Remi 当前提供的为准，通常包括 7.4 至最新版 |
| Debian / Ubuntu | Sury 仓库（Ubuntu 上为 `ppa:ondrej/php`） | `php8.3-fpm` | `php8.3-fpm` | 以 Sury 当前提供的为准，通常包括 7.4 至最新版 |
| Alpine | 官方 community 仓库 | `php83`、`php83-fpm` | `php-fpm83` | **仅限当前 Alpine 版本仓库自带的版本**（见 §16） |

**设计要点：**
- 每个平台的包名、服务名、配置路径差异，都放在 `module/php` 的平台映射表里。界面上统一显示为"PHP 8.3"。
- 界面列出的可安装版本，来自 `PkgManager.Available()` 的**实时查询结果**，不写死。
- **每个网站一个 FPM 池**：
  - 池配置文件为 `zp-<site>.conf`，放在对应 PHP 版本的 `php-fpm.d/` 目录下；
  - 以该网站的系统用户身份运行（见 §9.3.1）；
  - 监听 `/run/zeropanel/php/<site>.sock`，属组设为 Web 服务器用户，权限 0660；
  - 默认 `pm = ondemand`，`pm.process_idle_timeout = 10s`。闲置网站不保留 worker 进程，每个网站只在有访问时才占用内存。进程数上限可以按网站单独调整。
- **切换网站的 PHP 版本**：把池配置移到新版本的目录 → 重新渲染 Web 服务器配置 → 两边的 FPM 分别 reload。
- **扩展管理**：按平台映射扩展包名，例如 Remi 是 `php83-php-redis`，Sury 是 `php8.3-redis`，Alpine 是 `php83-pecl-redis`。
- **SELinux**：网站目录设为 `httpd_sys_content_t`，可写目录设为 `httpd_sys_rw_content_t`，FPM socket 设为 `httpd_var_run_t`。
- **第三方仓库**：Remi、Sury、EPEL 都属于 L3，首次启用时按 §8.1.1 的流程确认。开启"仅使用发行版软件源"后，PHP 多版本功能会受限，见 §8.1.1。

#### 9.3.1 网站系统用户策略

**默认独立、允许共用、禁止危险用户。**

| 规则 | 说明 |
|---|---|
| 默认独立 | 新建 PHP / Java / Python 网站时自动创建专属用户 `zp_<site>`（nologin、不建家目录） |
| 允许共用 | 在高级选项中可以选择"与已有网站共用用户"。多个网站使用同一个用户，但仍然各自有独立的 FPM 池，所以 PHP 版本和参数互不影响 |
| 允许使用已有用户 | 用于迁移（例如宝塔的 `www` 用户）。只能选普通用户，并受下面的禁止规则约束 |
| **禁止** | 网站不能以以下用户运行：`root`、Web 服务器的运行用户（`nginx`、`www-data`、`caddy`）、`zeropanel`、uid 小于 1000 的系统用户（面板自己创建的 `zp_*` 用户除外）。该规则由 core 强制执行，任何接口都无法绕过 |
| 回收 | 删除网站时，只有当这个用户不再被其他网站使用、并且是面板创建的，才删除该用户 |

**目录权限模型：**
- 网站根目录的属主是网站用户，属组是 Web 服务器的用户组。目录权限 0750，文件权限 0640。Web 服务器只能读，不能写。
- 可写目录（如上传目录、缓存目录）由网站在设置里声明。只有网站用户有写权限；在 SELinux 系统上，这些目录额外标记为 `httpd_sys_rw_content_t`。

**自动维护文件归属**（这是独立用户方案能否好用的关键）：
- 面板文件管理器中的新建、上传、解压、复制、移动操作，以及部署（如 git 拉取），都由 core **以目标网站用户的身份执行**，或者执行完后立即修正归属，避免产生属于 root 的文件。
- 每个网站提供"修复权限"按钮。执行前先预览将被修改的文件数量，再按权限模型重置。
- `zp doctor` 会检查网站目录中归属异常的文件，比如属于 root 的文件，并给出提示。
- 网站相关的计划任务默认以网站用户身份运行：`zp cron-run` 先以 root 启动，再降权到网站用户，这样各平台的行为一致。

**迁移已有网站**（导入已有目录时）：
1. 选项 A，**推荐**：把文件归属改为新建的网站用户。修改前预览受影响的文件数量。
2. 选项 B：继续使用目录原来的属主，例如 `www`。前提是这个用户不在禁止名单内。

#### 9.3.2 Java 与 Python 原生应用网站及动态多版本运行时

面板在网站管理页按项目类型拆分为独立页签（`PHP 项目`、`Java 项目`、`Python 项目`、`反向代理`、`纯静态站`），且**不把 JDK 与 Python 版本写死在静态 YAML 配方中**，而是提供三合一动态多版本运行时管理器：

- **动态多版本发现与安装（不限固定版本号）**：
  1. **本机全盘自动发现**：实时扫描 `/usr/lib/jvm/*`、`/usr/local/*`、`/opt/*`、`/usr/bin/python3*` 等路径下的可执行解释器，自动探测并缓存真实版本号，无需手工登记即可在建站时选用；
  2. **在线多版本直装与系统源实时查询**：
     - **Eclipse Adoptium (Temurin) 实时源**：动态拉取上游发布的全部 Java 大版本列表（`8 / 11 / 17 / 21 / 24 / 25...`），可选精简 `JRE` 或完整 `JDK`，Alpine 自动匹配 `alpine-linux` (`musl`) 构建包，强制校验官方 SHA-256 后解压至 `/usr/local/lib/zp-runtimes/java/`，彻底突破老系统软件源缺少新版 JDK 的限制；
     - **发行版软件源实时查询**：通过 `PkgManager.Available()` 实时列出当前 `apt / dnf / apk` 源内实际可装的 `openjdk-*` 与 `python3.*` 并存包；
  3. **自定义本地路径绑定与任意 `.tar.gz` 归档导入**：支持一键绑定用户自行部署的任意 `JAVA_HOME`（如 Oracle JDK、GraalVM、Dragonwell、Corretto）或自定义 Python 路径（如 Conda / pyenv），也支持从内网或国内镜像 URL 下载校验 `.tar.gz` 归档；移除运行时前强制检查站点引用计数（占用中返回 `409 RUNTIME_IN_USE`），且解绑自定义路径绝不误删用户原始目录。
- **原生系统服务守护（与面板彻底解耦）**：
  - 每个启用的 Java / Python 网站生成独立的系统服务 `zp-app-<id>`（systemd 写入 `/etc/systemd/system/zp-app-<id>.service`，Alpine OpenRC 写入 `/etc/init.d/zp-app-<id>`）；
  - 环境变量经格式校验后写入 `/etc/default/zp-app-<id>`（权限 `0600`，由 init 主进程读取后再降权），标准输出与错误日志追加至 `/var/log/zp-apps/site-<id>.log`；
  - 停止、重启甚至执行 `zp uninstall --purge` 卸载面板，所有托管运行时（`/usr/local/lib/zp-runtimes/`）、网站系统服务、环境变量与 Nginx/Caddy 反代配置均保持原样继续运行。
- **隔离用户与零 Shell 参数构造**：
  - 完整复用 §9.3.1 网站系统用户策略（默认 `zp_<site>`，Core 硬性拦截 `root`、Web 服务器用户与 `zeropanel`，自动跳过符号链接修正目录归属，对 `.venv/bin/*` 保留 `0750` 可执行位）；
  - 严禁通过 `sh -c` 拼接用户参数，拦截一切 Shell 控制符、`..` 路径穿越及 `LD_PRELOAD` / `LD_LIBRARY_PATH` 危险环境变量，并在节点内校验应用端口冲突；
  - **Java 站点**：未显式指定堆上限时默认注入 `-Xms128m -Xmx512m`（防止 1C1G 小内存机器被 JVM 默认堆占满），自动注入 `-Djava.awt.headless=true`、`-Dserver.port=<port>` 与对应 `JAVA_HOME`；
  - **Python 站点**：支持按站点指定不同版本的 Python 基础解释器构建独立 `.venv` 虚拟环境并安装 `requirements.txt`，支持 `uvicorn`（ASGI）、`gunicorn`（WSGI）与 `python`（脚本直启）三种模式。
- **Web 反代与证书联动**：保存站点时自动将当前激活的 Nginx 或 Caddy 反代至 `http://127.0.0.1:<app_port>`（含 WebSocket 升级头转发与 SELinux `httpd_can_network_connect` 自动放行），无缝复用 `cert` 模块的 HTTPS 证书。

### 9.4 Docker 容器与 Compose 编排（可选模块）

遵循"以原生部署为主、Docker 作为可选补充"的原则，面板提供**零重型第三方 SDK 依赖**的轻量级容器管理模块（`internal/module/docker`）：

- **按需启用、零空闲开销**：不引入庞大的官方 Docker Go SDK，直接由 `core` 通过标准库 `http.Client` 连接本机 Unix Socket（`/var/run/docker.sock`）访问无版本前缀的 Docker Engine API；未安装或未启动 Docker 时无任何后台轮询与内存占用，`GET /api/v1/modules` 动态探测可用状态，界面引导按发行版一键安装 `docker-ce`（L2 源，受 `repo_policy` 约束）或系统原生包（Alpine `docker + docker-cli-compose` / Debian `docker.io`）。
- **守护进程安全基线（`daemon.json`）**：默认开启 `"live-restore": true`（保证重启或升级 `dockerd` 时不中断正在运行的业务容器，契合面板"管理进程与业务解耦"原则）与 `json-file` 日志轮转（默认 `50m × 3`，防止容器标准输出撑爆小容量云盘），以非破坏合并方式读写 `/etc/docker/daemon.json`，保留用户手写的自定义字段；修改守护配置强制要求 10 分钟二次身份验证。
- **全生命周期与交互式终端**：
  - **容器管理**：自动拉取缺失镜像并创建启动容器（支持端口映射、卷挂载、环境变量、重启策略与内存硬上限）、启停/重启/删除、8 字节多路复用帧自动解包日志查看、按需单次采样 CPU/内存/网络指标，以及复用 `pty + WebSocket` 二进制流与 10 分钟二次验证保护的 `docker exec` 交互式容器终端（天然支持跨多机隧道远程进入 Agent 节点容器）。
  - **Compose 编排**：以 SQLite `compose_projects` 表为唯一事实来源（面板备份自动纳管），渲染 `/opt/zeropanel/compose/<project>/compose.yaml` 与 `0600` `.env`，通过参数数组调用 `docker compose` 执行 `up -d / down / pull / restart`，并按 `com.docker.compose.project` 标签关联实时运行容器数。
  - **镜像、网络与存储卷**：支持异步流式拉取镜像、一键清理悬空镜像与未挂载空卷（Prune）、创建自定义子网桥接网络（内置 `bridge / host / none` 强制防误删保护）及本地持久化存储卷。

---

## 10. 面板自身管理

### 10.1 配置分层

| 位置 | 内容 | 原因 |
|---|---|---|
| `config.toml` | 监听地址、端口、安全入口、TLS 模式、数据目录、日志、角色、安全模式 | 启动前就必须知道；数据库损坏时也能手动修改 |
| SQLite | 用户、2FA、白名单、会话、模块配置、业务数据 | 其余所有设置 |

```toml
[server]
listen   = "0.0.0.0"
port     = 9800                 # 固定默认端口
entry    = "/a8f3k2x9q7"        # 安装时随机生成的安全入口
tls_mode = "self-signed"        # self-signed | acme | custom | off
domain   = ""

[paths]
data_dir = "/var/lib/zeropanel"
log_dir  = "/var/log/zeropanel"

[log]
level       = "info"
max_size_mb = 20
max_files   = 5

[node]
role      = "standalone"        # standalone | master | agent
safe_mode = false               # true 时强制只监听 127.0.0.1
```

**端口策略：固定端口 + 随机入口。**
- 默认端口 `9800`。安装时可以用 `--port` 参数或 `ZP_PORT` 环境变量指定其他端口；默认端口被占用时，安装程序会提示用户换一个。
- 端口固定，方便写文档、配置云厂商的安全组。安全性主要依靠随机入口（10 位以上字母数字）：入口不对，任何路径都返回 404。

### 10.2 `zp` 交互菜单

**执行 `zp` 不带参数时进入数字菜单**，这是面向用户的主要方式。子命令只供脚本和自动化使用，两者调用同一组 action 函数。

```
============== ZeroPanel 管理工具 v0.1.0 ==============
 状态: ● 运行中   地址: https://1.2.3.4:9800/a8f3k2x9q7
 节点: standalone  系统: Rocky Linux 9 (systemd)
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
 (0)  退出
=======================================================
请输入编号:
```

| 编号 | 功能 | 对应子命令（供脚本使用） |
|---|---|---|
| 1 / 2 / 3 | 启动、停止、重启 | `zp start` / `zp stop` / `zp restart` |
| 4 | 查看面板信息 | `zp info` |
| 5 | 修改密码（留空则随机生成） | `zp passwd [--random]` |
| 6 | 修改用户名 | `zp username <name>` |
| 7 | 修复与自检 | `zp doctor [--fix]` |
| 8 | 修改端口 | `zp port <n>` |
| 9 | 修改安全入口 | `zp entry <path>` |
| 10 | 清空 IP 白名单 | `zp whitelist clear` |
| 11 | 关闭 2FA | `zp 2fa off` |
| 12 | 开关安全模式 | `zp safe-mode on\|off` |
| 13 | 查看日志 | `zp logs [-f]` |
| 14 | 备份与恢复 | `zp backup` / `zp restore <file>` |
| 20 | 更新 | `zp update [-y] [--channel beta]` |
| 21 | 回滚 | `zp rollback [-y]` |
| 22 | 多机管理 | `zp node join <url> --token <t>` / `zp node leave` |
| 99 | 卸载 | `zp uninstall [--purge] [-y]` |

内部子命令（不在菜单中显示）：`zp serve`、`zp _gateway`、`zp cron-run <id>`、`zp cert-renew`、`zp setup`、`zp _upgrade`。

**交互规范：**
- 每项操作完成后提示"按回车返回菜单"，不直接退出。
- 危险操作（卸载、回滚、恢复）需要二次确认；卸载还要再单独确认是否删除数据，默认不删除。
- 非 root 用户运行时提示使用 `sudo zp`；标准输入不是 TTY 时，不进入菜单，改为打印子命令帮助。
- 双栏布局用 `go-runewidth` 计算中文宽度来对齐；支持 `NO_COLOR` 关闭颜色；根据 `LANG` 切换中英文。
- 只用逐行输出，不使用全屏 TUI，保证在 busybox、网页 VNC、串口控制台中都能正常显示。

**与 core 的通信：**
- core 运行时，菜单通过 `core.sock` 调用内部 API。core 用 `SO_PEERCRED` 识别出调用方是 uid 0，视为本机 root，免登录。
- core 没有运行时，菜单直接读写 `config.toml` 和 `panel.db`（用 SQLite 文件锁防止并发写）。

### 10.3 进程守护

服务文件由 `zp` 自己生成（`zp setup` 时生成，升级时自动修正）。init 系统只管理 core，gateway 由 core 负责监督。

**systemd**（`/etc/systemd/system/zeropanel.service`）：

```ini
[Unit]
Description=ZeroPanel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/zp serve
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```

**OpenRC**（`/etc/init.d/zeropanel`）：

```sh
#!/sbin/openrc-run
name="zeropanel"
command="/usr/local/bin/zp"
command_args="serve"
supervisor="supervise-daemon"
respawn_delay=3
output_log="/var/log/zeropanel/stdout.log"
error_log="/var/log/zeropanel/stdout.log"

depend() {
    need net
    after firewall
}
```

### 10.4 安装与交互向导

`install.sh` 用 POSIX sh 编写（兼容 busybox ash），**只负责下载和校验**：

1. 检查是否为 root，识别架构；
2. 下载对应架构的 `zp` 和 `SHA256SUMS`，校验 sha256；签名由 `zp` 首次运行时自行验证；
3. 安装到 `/usr/local/bin/zp`，然后执行 `zp setup "$@"`（透传 `-y`、`--port`、`--username` 等参数）。

`zp setup` 由 Go 代码完成交互式引导与系统初始化：

1. **双模式自适应（交互式向导 + `-y / --yes` 静默模式）**：
   - 在交互式终端执行（包括 `curl ... | sudo sh` 管道模式下自动读取 `/dev/tty`）且未附带 `-y / --yes` 时，自动弹出 5 步配置向导（直接按回车即采用括号内安全默认值）：**数据存储目录** `[/var/lib/zeropanel]`、**监听端口** `[9800，实时检测占用]`、**安全入口** `[/<随机10位>]`、**管理员用户名** `[zp_<随机6位>，不再固定 admin]`、**管理员密码** `[终端无回显输入，留空回车自动生成 16 位强密码]`；
   - 附带 `-y / --yes` 或在无 TTY 的自动化环境中运行时，跳过提问直接生成随机安全入口、随机管理员用户名 `zp_xxxxxx` 与 16 位随机强密码（亦可通过 `--port`、`--entry`、`--username`、`--password` 显式指定）。
2. 平台检测，遇到不支持的系统直接报错退出；
3. 创建系统用户 `zeropanel`、各个目录、`secret.key` 和 `identity.key`，初始化数据库；
4. 生成自签 HTTPS 证书；
5. 放行面板端口：防火墙，以及 SELinux（执行 `semanage port -a -t <类型>`）；
6. 注册并启动服务，等待健康检查通过；
7. 打印完整访问地址、安全入口、管理员账号与初始密码摘要，并提示"输入 `sudo zp` 打开管理菜单"。
8. 安装完成后，管理员既可在 CLI（`zp username <name>` 或菜单第 6 项）修改用户名，也可直接在 Web 端顶栏账户弹窗或「面板与安全设置 -> 管理员账号与密码」（`POST /api/v1/auth/username`，受 10 分钟二次身份验证保护）随时修改管理员用户名。

### 10.5 更新与回滚

```mermaid
sequenceDiagram
  participant U as 用户(菜单/Web)
  participant H as zp _upgrade (独立进程)
  participant S as init 系统
  participant N as 新版 zp serve
  U->>H: 发起更新
  H->>H: 下载、校验 sha256 和 minisign 签名
  H->>H: VACUUM INTO 备份 panel.db
  H->>H: 当前二进制保存为 bin/zp.prev
  H->>H: rename 原子替换 /usr/local/bin/zp
  H->>S: restart zeropanel
  S->>N: 启动 core，core 拉起 gateway
  N->>N: 执行数据库迁移
  H->>N: 通过 core.sock 轮询健康检查 (最长 30s)
  alt 健康
    H-->>U: 更新成功
  else 失败
    H->>H: 恢复 zp.prev 和数据库备份
    H->>S: restart zeropanel
    H-->>U: 已自动回滚，并附带失败日志
  end
```

**要点：**
- 升级执行器必须**脱离面板服务的进程组**，否则重启服务时它会被一起杀掉：
  - systemd 下用 `systemd-run --unit=zeropanel-upgrade --collect zp _upgrade ...` 启动，因为默认的 `KillMode=control-group` 会杀掉同一 cgroup 内的所有进程；
  - OpenRC 下用 `setsid` 启动即可。
- minisign 公钥编译进二进制。签名校验失败时拒绝更新，且不提供跳过选项。
- 提供 `stable` 和 `beta` 两个更新通道；数据库迁移只能向前，所以回滚必须依赖升级前的数据库备份。
- 面板只在检查更新时访问网络，没有其他遥测。

### 10.6 备份与恢复

- **备份内容**：`panel.db`（用 `VACUUM INTO` 生成一致性快照）、`config.toml`、`secret.key`、`identity.key`、面板证书和网站证书。
- **格式**：`zeropanel-backup-<host>-<time>.tar.gz`，可选用密码加密（age）。
- **存储位置**：本地，后续支持 S3 和 WebDAV；可在 Web 端设置定时备份。
- **恢复**：用于迁移到新服务器或灾难恢复。恢复后执行"重新渲染全部配置"（Web 服务器、PHP 池、cron 等），确保系统状态和数据库一致。
- `secret.key` 丢失会导致数据库中的加密字段无法解密，因此备份时必须包含它，界面上也要明确提示这一点。

### 10.7 卸载

- **默认（业务连续性保护模式）**：停止面板服务并取消开机自启，删除面板服务文件、二进制和面板端口的防火墙规则，**保留** `/var/lib/zeropanel`；Nginx、Caddy、PHP、JDK/Python、数据库等已安装的软件以及网站目录原样保留照常运行。
- **`--purge`**：同时删除面板自身数据目录（`/var/lib/zeropanel`）、日志、配置和系统用户 `zeropanel`。
- **按需清理受管业务环境（可选，适用于退租或整机重置）**：管理员可在 Web 卸载弹窗切换至「连同清理受管业务环境」模式，或在 CLI 传入对应开关分级清理（高危销毁需二次输入大写 `DESTROY` 确认，且目录删除强制经过路径深度与工作目录防误删守卫）：
  - `--remove-sites`：停止并卸载各站点 `zp-app-*` 守护服务、清理虚拟主机配置、回收面板创建的 `zp_*` 隔离账号，并删除受管网站根目录；
  - `--remove-runtimes`：停止并卸载 Nginx、Caddy、已装多版本 PHP-FPM 软件包及面板安装的 JDK/Python 运行时（用户手动绑定的 `custom` 本地外部目录仅解绑、绝不删除物理文件）；
  - `--remove-apps`（及子开关 `--purge-app-data`）：停止并卸载配方应用与数据库（MySQL / MariaDB / PostgreSQL / Redis 等），仅在显式开启 `--purge-app-data` 时一并删除 `/var/lib/mysql` 等底层数据目录；
  - `--purge-all`：整机重置快捷开关（等价同时开启 `--purge --cron delete --remove-sites --remove-runtimes --remove-apps --purge-app-data`）。
- **计划任务**依赖 `zp cron-run`，卸载时可选择「保留但注释掉（推荐）」或「直接删除计划任务配置」。

### 10.8 自我保护

- **改动确认 + 超时回滚**：修改端口、入口、监听地址、白名单、TLS 后，新配置立即生效，但必须在 60 秒内用新配置访问并点击确认，否则自动恢复旧配置。从 Web 端修改时启用这个机制，从 CLI 修改时不启用。
- **安全模式**：只监听 `127.0.0.1`，用户通过 `ssh -L` 隧道访问。
- **`zp doctor` 检查项**：
  - 服务和进程：core、gateway 是否在运行，二进制和服务文件版本是否一致
  - 网络：端口监听情况、防火墙放行情况
  - 权限：SELinux 端口和上下文、文件权限（例如 `panel.db` 必须是 0600）
  - 资源：证书有效期、磁盘空间
  - 数据：数据库完整性（`PRAGMA integrity_check`）

  加 `--fix` 自动修复能修的问题。

---

## 11. 安全设计

| 方面 | 措施 |
|---|---|
| 进程权限 | 权限分离：面向网络的 gateway 以 `zeropanel` 用户运行，root 的 core 只通过 Unix socket 提供服务（§5） |
| 暴露面 | 固定端口 + 随机安全入口；**所有** HTTP 路径（包括 UI 和 API）都必须带入口前缀，前缀不匹配的请求一律返回空的 404 |
| 认证 | 密码用 argon2id 存储；支持 TOTP 双因素认证，并提供恢复码；登录失败按 IP 和用户名指数退避（gateway 先粗粒度限流，core 再精确限流） |
| 会话 | HttpOnly + Secure + `SameSite=Strict` Cookie；空闲超时和绝对超时；可选绑定 IP；可在 Web 端查看并踢掉会话 |
| 二次验证 | 终端、用户和权限管理、卸载、恢复、安全设置等操作，要求最近 10 分钟内重新验证过 |
| CSRF | 写操作要求携带 `X-CSRF-Token` 请求头，由 core 校验 |
| 内部身份 | Ed25519 签名的短期令牌，绑定节点和请求 ID，带防重放校验 |
| API Key | 自动化场景使用；可设置权限范围和过期时间；只在创建时显示一次 |
| 审计 | 所有写操作和终端会话的开启、关闭都记录：谁、何时、从哪个 IP、做了什么、结果如何 |
| 敏感数据 | 数据库密码、DNS API 凭据等，用 `secret.key` 派生的密钥以 AES-GCM 加密存储 |
| 命令执行 | 统一使用参数数组执行命令，禁止 shell 拼接；用户输入的路径必须规范化，并做白名单校验 |
| 网站隔离 | 默认每个 PHP / Java / Python 网站使用独立的系统用户（PHP 独立 FPM 池，Java/Python 独立 systemd/OpenRC 服务）；允许多个网站共用一个用户；禁止以 root 或 Web 服务器用户运行（§9.3.1、§9.3.2） |
| 软件来源 | 三级信任分级，L3 仓库需要用户确认，GPG 指纹写死在代码里，可开启"仅使用发行版软件源"（§8.1.1） |
| 传输 | 默认启用 HTTPS（自签证书），可切换为 ACME 证书或自定义证书 |
| 更新 | 使用 minisign 签名，公钥内置在二进制中 |

---

## 12. API 约定

- **前缀**：`/{entry}/api/v1`
- **全局资源**：`/auth`、`/users`、`/settings`、`/nodes`、`/audit`、`/tasks`
- **节点资源**：`/nodes/{node}/monitor`、`/nodes/{node}/files`、`/nodes/{node}/sites`、`/nodes/{node}/php` 等
- **WebSocket**：`/nodes/{node}/ws/terminal`、`/nodes/{node}/ws/monitor`、`/ws/tasks/{id}`
- **响应**：使用 HTTP 状态码表达语义。错误体格式为：
  ```json
  { "error": { "code": "SITE_DOMAIN_EXISTS", "message": "域名已被使用", "detail": {} } }
  ```
- **分页**：`?page=1&size=20`，响应中包含 `total`。
- **长耗时操作**（安装软件、申请证书、备份等）：立即返回 `202 { "task_id": "..." }`，进度和日志通过任务 API 或 WS 获取。
- **内部接口**（仅 core.sock 可访问）：`/_auth/check`、`/_health`、`/_cli/*`。

### 12.1 任务系统

- 任务记录存入 `tasks` 表，字段包括类型、状态（`pending`、`running`、`success`、`failed`、`interrupted`）、进度、日志路径、发起人、所属节点。
- 同一资源上的任务串行执行，例如包管理器操作，或对同一个网站的操作。
- 面板重启时，把仍处于 `running` 状态的任务标记为 `interrupted`，由用户决定是否重试。

---

## 13. 数据存储

- 使用 SQLite，开启 WAL 模式；配置 `busy_timeout=5000`、`foreign_keys=ON`。只有 core 能访问数据库。
- 首发前全量表结构统一维护在单一 `0001_init.sql` 中；后续正式发版演进时按序号追加迁移文件并通过 `embed` 打包进二进制，启动时先自动备份再执行迁移。

**主要表（初稿）：**

| 表 | 说明 |
|---|---|
| `users` | 用户、密码哈希、TOTP 密钥（加密存储）、恢复码 |
| `sessions` | 会话（只存令牌哈希）、IP、最近一次二次验证的时间 |
| `api_keys` | API Key 的哈希值、权限范围、过期时间 |
| `settings` | 键值形式的面板设置（包括 `repo_policy`） |
| `repo_consents` | 已获同意的 L3 仓库、同意人、时间 |
| `audit_logs` | 审计日志 |
| `tasks` | 异步任务 |
| `metrics` | 每分钟聚合的监控数据 |
| `web_server` | 当前节点启用的 Web 服务器及其状态 |
| `sites` | 网站（域名、类型、根目录或上游地址、PHP 版本、Java/Python 运行时与端口/入口/参数/环境变量、所属网站用户、可写目录、TLS 配置、自定义配置片段） |
| `site_users` | 网站系统用户（用户名、uid、是否由面板创建）；与 `sites` 是一对多关系 |
| `php_runtimes` | 已安装的 PHP 版本、扩展、ini 覆盖项 |
| `language_runtimes` | 面板安装或用户自定义绑定的多版本 JDK / Python 解释器记录 |
| `certificates` | 证书元数据和续期状态 |
| `cron_jobs` / `cron_runs` | 计划任务及其执行记录 |
| `apps` | 已安装的应用、配方版本、参数（敏感字段加密） |
| `databases` | 托管的数据库实例、库和用户 |
| `compose_projects` | 托管的 Docker Compose 编排项目（`compose.yaml`、`.env`、目录路径与备注） |
| `nodes` | 节点（多机模式） |

---

## 14. 应用配方

每个应用由一个 YAML 文件描述。新增应用只需要加配方，不用改代码。配方仓库可以独立更新；内置数据库与缓存配方（MariaDB、MySQL、PostgreSQL、Redis）均支持**安装时下拉选择大版本**，兼顾上游官方源多版本部署与 `distro_only`（L1）系统自带源模式：

```yaml
id: postgresql
name: PostgreSQL
version: "16"
category: database
params:
  - key: db_version
    label: 数据库版本
    default: "16"
    immutable: true           # 安装后锁定大版本，保护底层表空间与页面格式
    options:
      - { value: "17", label: "PostgreSQL 17 (最新稳定版)" }
      - { value: "16", label: "PostgreSQL 16 (主流生产推荐版)" }
      - { value: "15", label: "PostgreSQL 15 (稳定兼容版)" }
      - { value: "14", label: "PostgreSQL 14 (经典长期版)" }
      - { value: "distro", label: "系统自带默认版 (免外部仓库 · 兼容 L1 模式)" }
  - key: bind
    default: "127.0.0.1"
  - key: port
    default: "5432"
  - key: superuser_password
    generate: random(24)
    secret: true
sources:                      # 同时按平台信息与所选参数 (when.params) 从上到下匹配
  - when: { distro: alpine, params: { db_version: "!=distro" } }
    type: pkg
    packages: ["postgresql{{.db_version}}", "postgresql{{.db_version}}-client"]
    service: postgresql
    config_path: "/etc/postgresql{{.db_version}}/conf.d/99-zeropanel.conf"
    data_dir: "/var/lib/postgresql/{{.db_version}}/data"
  - when: { family: rhel, version: ">=8", params: { db_version: "!=distro" } }
    type: pkg
    repos: [pgdg]
    packages: ["postgresql{{.db_version}}-server", "postgresql{{.db_version}}"]
    service: "postgresql-{{.db_version}}"
    config_path: "/var/lib/pgsql/{{.db_version}}/data/conf.d/99-zeropanel.conf"
    data_dir: "/var/lib/pgsql/{{.db_version}}/data"
    init_cmd: ["/usr/pgsql-{{.db_version}}/bin/postgresql-{{.db_version}}-setup", "initdb"]
  - when: { family: debian, params: { db_version: distro } }
    type: pkg
    packages: [postgresql, postgresql-client]
    service: postgresql
    config_path: /etc/postgresql/conf.d/99-zeropanel.conf
config:
  template: postgresql.conf.tmpl   # 使用 Go text/template 渲染
  mode: "0644"
selinux:
  ports: [{ port: "{{.port}}", type: postgresql_port_t }]
health:
  tcp: "{{.bind}}:{{.port}}"
  timeout: 30s
uninstall:
  keep_data_by_default: true
```

- **多版本选择与安装后锁定（`options` + `immutable` + `when.params`）**：
  - 参数声明 `options` 时，前端自动渲染下拉选择框并由后端执行白名单校验；`sources` 支持通过 `when.params`（如 `db_version: distro` vs `db_version: "!=distro"`）匹配不同软件源，并在 `packages`、`service`、`config_path`、`data_dir`、`init_cmd` 中插值 `{{.db_version}}`（在 RHEL 系列同时自动切换 `dnf module` 模块流）。
  - 内置配方默认提供主流 LTS 版本选项：**PostgreSQL**（`17 / 16 / 15 / 14 / distro`）、**MariaDB**（`11.4 / 10.11 / 10.6 / distro`）、**MySQL**（`8.4 / 8.0 / 5.7 / distro`）、**Redis**（`7.4 / 7.2 / 6.2 / distro`）；开启 `distro_only`（仅使用 L1 发行版源）时自动预选免外部仓库的 `distro` 版本。
  - 标记 `immutable: true` 的版本参数仅在首次安装时可选，后续调用 `UpdateConfig` 修改端口、内存或缓冲池时自动锁定原已装大版本，防止意外破坏 `/var/lib/mysql` 或 `/var/lib/pgsql` 底层数据目录格式（跨大版本升级统一引导先导出 `.sql.gz` 备份）。
- `type` 支持 `pkg`（发行版包管理器）、`binary`（官方静态二进制，需提供 URL 和 sha256），后续加 `script`（受限脚本）。
- 如果当前平台没有匹配的安装源，界面上把该应用标记为"本系统不支持"，并显示原因。
- 安装流程：解析参数 → 匹配安装源与版本分支 → 启用所需软件仓库/模块流 → 安装 → 渲染配置 → 处理 SELinux 和防火墙 → 注册并启动服务 → 健康检查 → 写入 `apps` 表。整个流程作为一个任务执行，任何一步失败都按已完成的步骤逆序回滚。
- Nginx、Caddy、PHP 以及 Java / Python 多版本语言运行时有专门的动态模块（§9.2、§9.3），不写死在通用配方里。

---

## 15. 多服务器管理

### 15.1 角色

| 角色 | 进程 | 说明 |
|---|---|---|
| standalone | core + gateway | 默认角色，单机完整面板 |
| master | core + gateway | 完整面板，gateway 额外承担隧道服务端 |
| agent | core + gateway | gateway 不监听公网端口、不提供 UI，只作为隧道客户端；本机只能用 CLI 菜单 |

三种角色是同一个二进制，通过 `config.toml` 的 `node.role` 区分。standalone 可以升级为 master（Web 设置页或菜单第 22 项）。

### 15.2 接入流程

```mermaid
sequenceDiagram
  participant A as agent
  participant M as master
  Note over M: 管理员在 Web 端生成一次性 token (15 分钟有效，同时输出裸机一键安装接入与已有节点接入两条命令)
  A->>M: install.sh ... join / zp node join https://master:9800/entry --token T
  Note over A: 若为裸机，自动补齐 zeropanel 系统用户、密钥库与守护服务（不开放公网端口）
  A->>M: 提交 CSR + token + 主机信息
  M->>M: core 校验 token，用内置 CA 签发客户端证书
  M-->>A: 返回客户端证书、CA 证书、节点 ID、master 身份公钥
  A->>M: agent gateway 使用 mTLS 建立 WebSocket 长连接，再跑 yamux
  Note over A,M: 断线后指数退避重连
```

### 15.3 请求转发（与权限分离结合）

1. 浏览器请求 `/api/v1/nodes/{id}/...`，到达 master 的 gateway。
2. master gateway 调用 master core 的 `/_auth/check`。core 完成鉴权和权限判断后，签发一个绑定节点 `{id}` 的短期身份令牌。
3. master gateway 在 yamux 上打开一条新流，把请求（包括 WebSocket 升级请求）连同身份令牌**原样转发**给 agent gateway。
4. agent gateway 把请求转交给 agent core 的 `core.sock`，并把路径改写为 `nodes/local`。
5. agent core 用接入时保存的 master 公钥校验令牌的签名、有效期、节点 ID 和请求 ID，通过后执行请求，并把令牌里的用户身份写入本机审计日志。

- **agent 主动反向连接 master**，被控机器不需要开放任何入站端口，在 NAT 后面也能用。
- 模块代码**无需任何改动**就支持远程调用。
- agent 断开与 master 的连接时，本地的网站、计划任务、服务照常运行，不受影响。

### 15.4 节点生命周期

- master 端可以查看每个节点的在线状态、版本、系统信息和资源概况。
- 批量升级：master 下发版本号，agent 自行下载、校验，并走 §10.5 的升级和回滚流程。
- 协议带版本号：master 至少兼容比自己低 2 个次版本的 agent。
- 移除节点：master 吊销该节点证书；agent 执行 `zp node leave` 后恢复为 standalone 角色。

---

## 16. Alpine 支持说明与限制

Alpine 是一等支持平台，面板本身、监控、文件、终端、服务、计划任务、防火墙、Nginx、Caddy、数据库等功能都可以完整使用。但受限于 Alpine 的软件仓库和系统特性，以下功能有限制：

| 功能 | 限制 | 原因 |
|---|---|---|
| **PHP 多版本** | 只能安装**当前 Alpine 版本官方仓库自带的 PHP 版本**，通常同时有 2–3 个（例如 8.2、8.3、8.4）。**不支持**已被仓库移除的旧版本（如 7.4、8.0）。想用更新或更旧的版本，需要升级或更换 Alpine 版本 | Alpine 没有类似 Remi 或 Sury 的多版本 PHP 第三方仓库；面板不会自行编译 PHP，那样会违背"轻量"和"原生"的原则 |
| PHP 扩展 | 只能安装仓库里有对应包的扩展（`php83-*`、`php83-pecl-*`） | 同上 |
| 依赖 glibc 的软件 | 只提供 glibc 版本二进制的软件（部分商业或闭源软件）不可用 | Alpine 使用 musl libc |
| SELinux 相关功能 | 不适用，界面上会隐藏 | Alpine 不使用 SELinux |
| 日志查看 | 没有 journald，服务日志改为读取日志文件 | OpenRC 不提供 journald |

**界面行为**：
- 应用商店、PHP 版本列表只显示当前系统真正能装的条目。
- 不支持的条目显示为灰色，并给出原因，例如"Alpine 3.20 仓库未提供 PHP 7.4"。

---

## 17. 构建与发布

- 先构建前端（`web/` 下执行 `pnpm build`），再用 `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X version=..."` 编译 linux/amd64 和 linux/arm64 两个版本。
- 用 goreleaser 打包，生成 `SHA256SUMS`，并用 minisign 签名。
- **CI 检查**：`go vet`、单元测试、二进制体积上限检查、多发行版集成测试。集成测试在 Rocky 9、Alpine 3.20、Debian 12 中执行 `setup`、菜单主要操作、升级和回滚、卸载。
- 发行版适配层的集成测试必须在真实的 init 系统中运行，建议用虚拟机或带 systemd 的容器。
- 权限分离要有专门的测试：验证 gateway 的 uid、gateway 无法读取 `panel.db`、伪造或过期的身份令牌会被拒绝。

---

## 18. 路线图与待决事项

### 18.1 路线图

| 阶段 | 内容 | 完成标志 |
|---|---|---|
| M1 骨架 | 工程结构、`config`、`store`（含迁移）；**core/gateway 双进程、core.sock、身份令牌**；`zp setup`、systemd 和 OpenRC 服务生成；`zp` 菜单（1–6、8、9、12、13） | 三种发行版上都能一键安装，gateway 以非 root 身份运行，能登录，能通过菜单管理面板 |
| M2 安全基线 | 安全入口、会话、2FA、二次验证、限流、审计、面板设置页、改动确认和超时回滚、`zp doctor` | 通过基础安全自查和权限分离测试 |
| M3 基础运维 | 监控、文件管理、网页终端、进程管理 | |
| M4 系统管理 | 平台适配层完善、服务管理、计划任务、防火墙、SELinux 处理 | |
| M5 网站 | **Nginx 和 Caddy** 的安装与管理、网站管理、证书（统一签发、cron 续期） | 两种 Web 服务器都能部署 HTTPS 静态站和反向代理站 |
| M6 PHP | **PHP 多版本**（Remi、Sury、Alpine）、每站点 FPM 池和系统用户、扩展管理、PHP 网站 | 同一台机器上的两个网站可以分别跑不同 PHP 版本 |
| M7 生命周期 | 自更新和回滚、面板备份与恢复、卸载 | |
| M8 应用 | 配方引擎；MySQL/MariaDB、PostgreSQL、Redis | |
| M9 多机 | master/agent、接入、转发、批量升级 | |
| M10 容器（可选） | 零外部 SDK 的 Docker Engine Unix Socket 管理、Compose 编排、`live-restore` 守护配置与容器交互式终端 | 未安装时零空闲开销，支持跨节点透明管理 |
| 后续 | S3/WebDAV 远端对象存储备份、i18n 多语言完善 | |

### 18.2 待决事项

暂无。后续讨论中出现新问题再追加到这里。

---

## 19. 变更记录

| 版本 | 日期 | 变更 |
|---|---|---|
| v0.1 | 2026-12-05 | 初稿 |
| v0.2 | 2026-12-05 | 确定命令名 `zp`；端口策略改为固定端口 9800 + 随机入口；新增 Nginx 一等支持，证书由面板统一管理；新增 PHP 多版本共存（§9.3）和 Alpine 限制说明（§16）；**权限分离提前到 M1**，新增进程模型章节（§5），并调整多机转发流程；路线图中新增 PHP 阶段 |
| v0.3 | 2026-12-05 | 前端确定为 Vue 3 + Naive UI；确认实施权限分离；待决事项更新 |
| v0.4 | 2026-12-05 | 新增软件来源三级信任分级和"仅使用发行版软件源"开关（§8.1.1）；新增网站系统用户策略：默认独立、允许共用、禁止危险用户，并自动维护文件归属（§9.3.1）；FPM 池默认使用 ondemand 模式；新增 `repo_consents`、`site_users` 表；待决事项清空 |
| v0.5 | 2026-12-06 | 网站管理拆分为分项目类型专属页签（PHP/Java/Python/反向代理/静态站）；新增 Java 与 Python 原生应用托管及三合一动态多版本运行时管理（§9.3.2：全盘自动扫描 + Eclipse Adoptium 实时多版本校验直装 + 系统源实时查询 + 自定义本地目录/归档绑定）；全量表结构统一收拢为单一 `0001_init.sql` |
| v0.6 | 2026-12-06 | 声明式配方引擎新增 `options` 下拉选项、`immutable` 安装后版本锁定、`when.params` 条件分支与 `{{.db_version}}` 包名/路径模板插值（§14）；内置 MariaDB（11.4/10.11/10.6）、MySQL（8.4/8.0/5.7）、PostgreSQL（17/16/15/14）、Redis（7.4/7.2/6.2）全面支持多版本选择与 L1 系统自带源回退；全站前端界面升级为现代化设计体系 |
| v0.7 | 2026-12-06 | 新增轻量可选 Docker 容器与 Compose 编排模块（§9.4）：零外部 SDK 直连 `/var/run/docker.sock` 管理容器、镜像、网络、存储卷、Compose 编排栈（`compose_projects` 表）及 `pty + WebSocket` 交互式容器终端；默认启用 `live-restore` 容器热保活与 `50m×3` 日志防爆盘轮转，并天然支持多机集群跨节点管理 |
| v0.8 | 2026-12-06 | 升级 `install.sh` + `zp setup` 支持 `/dev/tty` 交互式 5 步配置向导与 `-y / --yes` 无人值守双模式（§10.4），初始默认账号由固定 `admin` 升级为防爆破随机用户名 `zp_xxxxxx`；新增 Web 端修改管理员用户名接口 `POST /api/v1/auth/username`（受 10 分钟二次验证保护）与前端账户设置界面；站点配置弹窗支持「追加片段」与「接管整份 Web / 服务单元配置」双模式在线编辑（含语法校验回滚与禁止 `root` 提权保护） |
| v0.9 | 2026-12-06 | 卸载体系升级为「默认业务连续性保护 + 可选分级业务清理」双模式（§10.7）：Web 端卸载弹窗、CLI 交互菜单（`99`）与 `zp uninstall` 均支持按需勾选停止并删除受管网站根目录（`--remove-sites`）、Nginx/Caddy/PHP/受管运行时（`--remove-runtimes`，严格保护用户外部自定义目录）、数据库及中间件（`--remove-apps`）与数据库底层数据目录（`--purge-app-data` / `--purge-all`），内置 `DESTROY` 二次确认与路径深度防误删守卫 |
| v0.10 | 2026-12-06 | 新增零外部依赖「通知与告警中心」模块：纯标准库内置 **WxPusher 微信推送**、Telegram Bot、飞书（含签名校验）、钉钉（含 SEC 加签）、企业微信、Bark、Server酱（自动分流 Turbo 与 Server酱³）、Gotify、SMTP 邮件（465 SSL / 587 STARTTLS）与通用 HMAC Webhook 共 10 种推送驱动，所有敏感 Token/密钥经 `secret.key` 加密落库（`notify_channels`、`notifications` 表）；复用分钟级采样器与各业务钩子支持 CPU/内存持续阈值 + 滞回恢复通知、磁盘空间、SSL 证书到期/续期失败、计划任务异常、备份状态、登录防爆破锁定及多机子节点离线/重连告警，并提供顶栏未读消息抽屉 |
