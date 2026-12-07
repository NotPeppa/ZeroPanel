package php

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NotPeppa/ZeroPanel/internal/system"
)

var SupportedSeries = []string{"8.4", "8.3", "8.2", "8.1", "8.0", "7.4"}

var StandardExtensions = []string{
	"mysqli",
	"pdo_mysql",
	"pgsql",
	"redis",
	"gd",
	"mbstring",
	"curl",
	"zip",
	"bcmath",
	"intl",
	"opcache",
	"imagick",
}

type VersionLayout struct {
	Version           string   `json:"version"`
	DisplayName       string   `json:"display_name"`
	BasePackages      []string `json:"base_packages"`
	FPMService        string   `json:"fpm_service"`
	PoolDir           string   `json:"pool_dir"`
	INIDropIn         string   `json:"ini_dropin"`
	RequiredRepos     []string `json:"required_repos"`
	Supported         bool     `json:"supported"`
	UnsupportedReason string   `json:"unsupported_reason,omitempty"`
}

// ResolveLayout maps a canonical PHP version (e.g. "8.3") to platform-specific package names, FPM service, and config paths (§9.3 & §16).
func ResolveLayout(info system.OSInfo, ver string, dataDir string, repoPolicy string, alpineAvail map[string]bool) VersionLayout {
	compact := strings.ReplaceAll(ver, ".", "") // "83"
	layout := VersionLayout{
		Version:     ver,
		DisplayName: "PHP " + ver,
		Supported:   true,
	}

	switch info.Family {
	case "rhel":
		layout.BasePackages = []string{
			fmt.Sprintf("php%s-php-fpm", compact),
			fmt.Sprintf("php%s-php-cli", compact),
			fmt.Sprintf("php%s-php-common", compact),
		}
		layout.FPMService = fmt.Sprintf("php%s-php-fpm", compact)
		layout.PoolDir = fmt.Sprintf("/etc/opt/remi/php%s/php-fpm.d", compact)
		layout.INIDropIn = fmt.Sprintf("/etc/opt/remi/php%s/root/etc/php.d/99-zeropanel.ini", compact)
		layout.RequiredRepos = []string{"epel", "remi"}
		if repoPolicy == "distro_only" {
			layout.Supported = false
			layout.UnsupportedReason = "当前已开启「仅使用发行版软件源 (distro_only)」，无法启用 EPEL/Remi 多版本 PHP 仓库"
		}

	case "debian":
		layout.BasePackages = []string{
			fmt.Sprintf("php%s-fpm", ver),
			fmt.Sprintf("php%s-cli", ver),
			fmt.Sprintf("php%s-common", ver),
		}
		layout.FPMService = fmt.Sprintf("php%s-fpm", ver)
		layout.PoolDir = fmt.Sprintf("/etc/php/%s/fpm/pool.d", ver)
		layout.INIDropIn = fmt.Sprintf("/etc/php/%s/fpm/conf.d/99-zeropanel.ini", ver)
		layout.RequiredRepos = []string{"sury-php"}
		if repoPolicy == "distro_only" {
			layout.Supported = false
			layout.UnsupportedReason = "当前已开启「仅使用发行版软件源 (distro_only)」，无法启用 Sury 多版本 PHP 仓库"
		}

	case "alpine":
		// §9.3 & §16: Alpine uses official L1 community repo; only versions currently in apk are available.
		layout.BasePackages = []string{
			fmt.Sprintf("php%s", compact),
			fmt.Sprintf("php%s-fpm", compact),
		}
		layout.FPMService = fmt.Sprintf("php-fpm%s", compact)
		layout.PoolDir = fmt.Sprintf("/etc/php%s/php-fpm.d", compact)
		layout.INIDropIn = fmt.Sprintf("/etc/php%s/conf.d/99_zeropanel.ini", compact)
		layout.RequiredRepos = nil

		if len(alpineAvail) > 0 {
			if !alpineAvail[fmt.Sprintf("php%s-fpm", compact)] {
				layout.Supported = false
				layout.UnsupportedReason = fmt.Sprintf("Alpine %s 官方仓库未提供 PHP %s（详见 Alpine 支持说明 §16）", info.Version, ver)
			}
		} else if ver == "7.4" || ver == "8.0" || ver == "8.1" {
			// Fallback heuristic when apk query isn't populated: Alpine 3.18+ dropped 7.4/8.0
			if ver == "7.4" || ver == "8.0" {
				layout.Supported = false
				layout.UnsupportedReason = fmt.Sprintf("Alpine %s 官方仓库已移除旧版 PHP %s（详见 Alpine 支持说明 §16）", info.Version, ver)
			}
		}

	default:
		// Non-Linux local dev / test mode
		layout.BasePackages = []string{fmt.Sprintf("php%s-fpm", ver)}
		layout.FPMService = fmt.Sprintf("php%s-fpm", ver)
		layout.RequiredRepos = []string{"remi"}
		if repoPolicy == "distro_only" {
			layout.Supported = false
			layout.UnsupportedReason = "当前已开启「仅使用发行版软件源 (distro_only)」"
		}
	}

	if os.Geteuid() != 0 && dataDir != "" {
		layout.PoolDir = filepath.Join(dataDir, "php", ver, "pool.d")
		layout.INIDropIn = filepath.Join(dataDir, "php", ver, "conf.d", "99-zeropanel.ini")
	}

	return layout
}

// ExtensionPackage maps a canonical extension name (e.g. "redis", "pdo_mysql") to the distro-specific package name (§9.3).
func ExtensionPackage(family, ver, ext string) string {
	compact := strings.ReplaceAll(ver, ".", "")
	ext = strings.ToLower(strings.TrimSpace(ext))

	switch family {
	case "rhel":
		switch ext {
		case "mysqli", "pdo_mysql":
			return fmt.Sprintf("php%s-php-mysqlnd", compact)
		case "redis", "imagick":
			return fmt.Sprintf("php%s-php-pecl-%s", compact, ext)
		default:
			return fmt.Sprintf("php%s-php-%s", compact, ext)
		}
	case "alpine":
		switch ext {
		case "redis", "imagick":
			return fmt.Sprintf("php%s-pecl-%s", compact, ext)
		default:
			return fmt.Sprintf("php%s-%s", compact, ext)
		}
	default: // debian / ubuntu Sury
		if ext == "mysqli" || ext == "pdo_mysql" {
			return fmt.Sprintf("php%s-mysql", ver)
		}
		return fmt.Sprintf("php%s-%s", ver, ext)
	}
}
