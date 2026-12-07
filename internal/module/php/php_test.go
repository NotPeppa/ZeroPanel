package php

import (
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

func TestResolveLayoutAcrossDistrosAndAlpinePolicy(t *testing.T) {
	// 1. RHEL 9 with Remi
	rhelInfo := system.OSInfo{Family: "rhel", Distro: "rocky", Version: "9.4", MajorVersion: 9}
	rhel83 := ResolveLayout(rhelInfo, "8.3", "", "all", nil)
	if !rhel83.Supported || rhel83.FPMService != "php83-php-fpm" {
		t.Fatalf("unexpected RHEL 8.3 layout: %+v", rhel83)
	}
	if len(rhel83.RequiredRepos) != 2 || rhel83.RequiredRepos[0] != "epel" || rhel83.RequiredRepos[1] != "remi" {
		t.Fatalf("expected epel+remi required repos on RHEL, got %v", rhel83.RequiredRepos)
	}

	// RHEL distro_only policy blocks L3 multi-version repos
	rhelDistroOnly := ResolveLayout(rhelInfo, "8.3", "", "distro_only", nil)
	if rhelDistroOnly.Supported {
		t.Fatal("expected Supported=false on RHEL when repo_policy=distro_only")
	}

	// 2. Debian 12 with Sury
	debInfo := system.OSInfo{Family: "debian", Distro: "debian", Version: "12", MajorVersion: 12}
	deb82 := ResolveLayout(debInfo, "8.2", "", "all", nil)
	if !deb82.Supported || deb82.FPMService != "php8.2-fpm" || deb82.RequiredRepos[0] != "sury-php" {
		t.Fatalf("unexpected Debian 8.2 layout: %+v", deb82)
	}

	// 3. Alpine 3.20 official apk multi-version & legacy version unsupported reason (§16)
	alpInfo := system.OSInfo{Family: "alpine", Distro: "alpine", Version: "3.20"}
	avail := map[string]bool{
		"php83-fpm": true,
		"php82-fpm": true,
	}
	alp83 := ResolveLayout(alpInfo, "8.3", "", "distro_only", avail)
	if !alp83.Supported || alp83.FPMService != "php-fpm83" || len(alp83.RequiredRepos) != 0 {
		t.Fatalf("expected Alpine 8.3 supported even under distro_only (official L1 apk), got %+v", alp83)
	}

	alp74 := ResolveLayout(alpInfo, "7.4", "", "all", avail)
	if alp74.Supported || !strings.Contains(alp74.UnsupportedReason, "Alpine") {
		t.Fatalf("expected Alpine 7.4 unsupported with Alpine §16 explanation, got %+v", alp74)
	}
}

func TestExtensionPackageMapping(t *testing.T) {
	cases := []struct {
		family string
		ver    string
		ext    string
		want   string
	}{
		{"rhel", "8.3", "mysqli", "php83-php-mysqlnd"},
		{"rhel", "8.3", "redis", "php83-php-pecl-redis"},
		{"rhel", "8.1", "mbstring", "php81-php-mbstring"},
		{"debian", "8.2", "pdo_mysql", "php8.2-mysql"},
		{"debian", "8.2", "redis", "php8.2-redis"},
		{"alpine", "8.3", "imagick", "php83-pecl-imagick"},
		{"alpine", "8.3", "gd", "php83-gd"},
	}
	for _, tc := range cases {
		got := ExtensionPackage(tc.family, tc.ver, tc.ext)
		if got != tc.want {
			t.Errorf("ExtensionPackage(%s, %s, %s) = %q, want %q", tc.family, tc.ver, tc.ext, got, tc.want)
		}
	}
}

func TestRenderFPMPoolAndINIDropIn(t *testing.T) {
	poolConf, err := RenderFPMPool(store.Site{
		ID:             7,
		Name:           "Blog",
		SiteUser:       "zp_blog_example_com",
		RootDir:        "/var/www/blog.example.com",
		FPMMaxChildren: 15,
	}, "/run/zeropanel", "nginx")
	if err != nil {
		t.Fatalf("RenderFPMPool error: %v", err)
	}
	for _, needle := range []string{
		"[zp_site_7]",
		"user = zp_blog_example_com",
		"listen = /run/zeropanel/php/site-7.sock",
		"listen.group = nginx",
		"pm = ondemand",
		"pm.max_children = 15",
		"pm.process_idle_timeout = 10s",
		"php_admin_value[open_basedir] = /var/www/blog.example.com:/tmp",
	} {
		if !strings.Contains(poolConf, needle) {
			t.Fatalf("expected pool config to contain %q, got:\n%s", needle, poolConf)
		}
	}

	iniOut, err := RenderINIDropIn(map[string]string{
		"upload_max_filesize": "100M",
		"memory_limit":        "512M",
	})
	if err != nil {
		t.Fatalf("RenderINIDropIn error: %v", err)
	}
	if !strings.Contains(iniOut, "memory_limit = 512M\nupload_max_filesize = 100M\n") {
		t.Fatalf("unexpected INI output:\n%s", iniOut)
	}

	if _, err := RenderINIDropIn(map[string]string{"memory_limit": "256M\nauto_prepend_file=/tmp/evil.php"}); err == nil {
		t.Fatal("expected newline injection in INI value to be rejected")
	}
	if _, err := RenderINIDropIn(map[string]string{"bad key!": "1"}); err == nil {
		t.Fatal("expected invalid INI key to be rejected")
	}
}
