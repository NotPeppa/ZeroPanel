package repo

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

// Catalog defines built-in software repositories with explicit L1/L2/L3 trust levels and pinned GPG fingerprints (§8.1.1).
var Catalog = []system.RepoSpec{
	{
		ID:             "nginx-official",
		Name:           "nginx.org 官方仓库",
		Family:         "all",
		Maintainer:     "F5 / Nginx Inc.",
		Purpose:        "提供上游最新稳定版 Nginx 软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://nginx.org/keys/nginx_signing.key",
		GPGFingerprint: "573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62",
	},
	{
		ID:             "caddy-official",
		Name:           "Caddy 官方软件源",
		Family:         "all",
		Maintainer:     "Caddy Web Server Project",
		Purpose:        "提供官方预编译 Caddy 服务器软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://dl.cloudsmith.io/public/caddy/stable/gpg.key",
		GPGFingerprint: "65760C51EDEA2017CEA2CA15155B6D79CA56EA34",
	},
	{
		ID:             "pgdg",
		Name:           "PostgreSQL PGDG 官方仓库",
		Family:         "all",
		Maintainer:     "PostgreSQL Global Development Group",
		Purpose:        "提供多版本 PostgreSQL (14/15/16/17) 数据库软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://www.postgresql.org/media/keys/ACCC4CF8.asc",
		GPGFingerprint: "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8",
	},
	{
		ID:             "mariadb-official",
		Name:           "MariaDB Foundation 官方仓库",
		Family:         "all",
		Maintainer:     "MariaDB Foundation",
		Purpose:        "提供 MariaDB 10.6 / 10.11 / 11.4 LTS 多版本软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://supplychain.mariadb.com/MariaDB-Server-GPG-KEY",
		GPGFingerprint: "177F4010FE56CA3336300305F1656F24C74CD1D8",
	},
	{
		ID:             "mysql-official",
		Name:           "Oracle MySQL 官方软件源",
		Family:         "all",
		Maintainer:     "Oracle Corporation",
		Purpose:        "提供 MySQL 5.7 / 8.0 / 8.4 LTS 官方社区版软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://repo.mysql.com/RPM-GPG-KEY-mysql-2023",
		GPGFingerprint: "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C",
	},
	{
		ID:             "redis-official",
		Name:           "Redis 官方软件源 (packages.redis.io)",
		Family:         "all",
		Maintainer:     "Redis Ltd.",
		Purpose:        "提供 Redis 6.2 / 7.2 / 7.4 多版本软件包",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://packages.redis.io/gpg",
		GPGFingerprint: "53706AB8C8E1FB6DC4C32BC322D45A5A228467C2",
	},
	{
		ID:             "docker-ce",
		Name:           "Docker 官方软件源 (download.docker.com)",
		Family:         "all",
		Maintainer:     "Docker Inc.",
		Purpose:        "提供最新稳定版 Docker Engine 与 Docker Compose v2 插件",
		Trust:          system.TrustL2Vendor,
		GPGURL:         "https://download.docker.com/linux/ubuntu/gpg",
		GPGFingerprint: "9DC858229FC7DD38854AE2D88D81803C0EBFCD88",
	},
	{
		ID:             "epel",
		Name:           "EPEL (Extra Packages for Enterprise Linux)",
		Family:         "rhel",
		Maintainer:     "Fedora Project Community",
		Purpose:        "RHEL/Rocky/Alma 扩展软件源（Remi 多版本 PHP 依赖该仓库）",
		Trust:          system.TrustL3Community,
		GPGURL:         "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-9",
		GPGFingerprint: "FF8AD1344597106ECE813B918A3872BF3228467C",
	},
	{
		ID:             "remi",
		Name:           "Remi's RPM Repository",
		Family:         "rhel",
		Maintainer:     "Remi Collet",
		Purpose:        "为 RHEL/Rocky/Alma 8/9 提供多版本 PHP (7.4–8.4) 并存支持",
		Trust:          system.TrustL3Community,
		GPGURL:         "https://rpms.remirepo.net/RPM-GPG-KEY-remi2024",
		GPGFingerprint: "FB3E8E8B3F09C8B6D6296A4D6217E76F478F8947",
	},
	{
		ID:             "sury-php",
		Name:           "Ondřej Surý PHP 仓库 (deb.sury.org / PPA)",
		Family:         "debian",
		Maintainer:     "Ondřej Surý (Debian PHP Maintainer)",
		Purpose:        "为 Debian/Ubuntu 提供多版本 PHP (7.4–8.4) 并存支持",
		Trust:          system.TrustL3Community,
		GPGURL:         "https://packages.sury.org/php/apt.gpg",
		GPGFingerprint: "15058500A0235D97F5D10063B188E2B695BD4743",
	},
}

type ConsentRequiredError struct {
	Repo system.RepoSpec
}

func (e *ConsentRequiredError) Error() string {
	return fmt.Sprintf("启用第三方社区仓库 %s (%s) 需要管理员确认", e.Repo.Name, e.Repo.ID)
}

var ErrDistroOnlyPolicy = errors.New("当前面板已开启「仅使用发行版软件源 (distro_only)」，禁止启用外部仓库")

func Lookup(repoID string) (system.RepoSpec, bool) {
	for _, r := range Catalog {
		if r.ID == repoID {
			return r, true
		}
	}
	return system.RepoSpec{}, false
}

// VerifyRepoAllowed enforces §8.1.1: checks `repo_policy` ("all" vs "distro_only") and L3 user consent.
func VerifyRepoAllowed(ctx context.Context, st *store.Store, actor, clientIP, repoID string, acceptRepos []string) (system.RepoSpec, error) {
	spec, ok := Lookup(repoID)
	if !ok {
		return system.RepoSpec{}, fmt.Errorf("未知的软件源标识 %q", repoID)
	}

	policy := "all"
	if v, err := st.GetSetting(ctx, "repo_policy"); err == nil && v != "" {
		policy = v
	}
	if policy == "distro_only" && spec.Trust != system.TrustL1Distro {
		return spec, ErrDistroOnlyPolicy
	}

	if spec.Trust == system.TrustL3Community {
		consented, err := st.HasRepoConsent(ctx, spec.ID)
		if err != nil {
			return spec, err
		}
		if !consented {
			if slices.Contains(acceptRepos, spec.ID) {
				if err := st.GrantRepoConsent(ctx, spec.ID, actor); err != nil {
					return spec, err
				}
				_ = st.WriteAudit(ctx, actor, clientIP, "repo.consent", spec.ID, "success", spec.Name)
				return spec, nil
			}
			return spec, &ConsentRequiredError{Repo: spec}
		}
	}
	return spec, nil
}
