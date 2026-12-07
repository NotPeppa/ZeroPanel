package webserver_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system/platform"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/caddy"
	"github.com/NotPeppa/ZeroPanel/internal/webserver/nginx"
)

func TestNginxAndCaddyRenderStaticAndProxyHTTPS(t *testing.T) {
	tmp := t.TempDir()
	plat := platform.Detect(nil)

	sites := []store.Site{
		{
			ID:           1,
			Name:         "Main Static",
			Domains:      []string{"example.com", "www.example.com"},
			SiteType:     "static",
			RootDir:      "/var/www/example.com",
			CertID:       10,
			ForceHTTPS:   true,
			HTTP2Enabled: true,
			GzipEnabled:  true,
			IndexFiles:   "index.html",
			CustomConfig: "add_header X-Test 1;",
			Enabled:      true,
		},
		{
			ID:            2,
			Name:          "Backend API",
			Domains:       []string{"api.example.com"},
			SiteType:      "proxy",
			ProxyUpstream: "http://127.0.0.1:4000",
			GzipEnabled:   true,
			Enabled:       true,
		},
	}
	certs := map[int64]store.Certificate{
		10: {
			ID:       10,
			CertPath: "/var/lib/zeropanel/certs/10/fullchain.pem",
			KeyPath:  "/var/lib/zeropanel/certs/10/privkey.pem",
		},
	}

	// 1. Nginx render
	ng := nginx.New(plat, nil, tmp, tmp)
	ngBundle, err := ng.Render(sites, certs, "/var/lib/zeropanel/acme-webroot")
	if err != nil {
		t.Fatalf("nginx.Render: %v", err)
	}
	conf1 := string(ngBundle.Files["sites/1.conf"])
	for _, must := range []string{
		"return 301 https://$host$request_uri;",
		"/.well-known/acme-challenge/",
		"ssl_certificate     /var/lib/zeropanel/certs/10/fullchain.pem;",
		"add_header X-Test 1;",
	} {
		if !strings.Contains(conf1, must) {
			t.Fatalf("nginx static conf missing %q:\n%s", must, conf1)
		}
	}
	conf2 := string(ngBundle.Files["sites/2.conf"])
	if !strings.Contains(conf2, "proxy_pass http://127.0.0.1:4000;") {
		t.Fatalf("nginx proxy conf missing proxy_pass:\n%s", conf2)
	}

	// 2. Caddy render (automatic_https disabled, panel cert loaded via load_files)
	cd := caddy.New(plat, nil, tmp, tmp)
	cdBundle, err := cd.Render(sites, certs, "/var/lib/zeropanel/acme-webroot")
	if err != nil {
		t.Fatalf("caddy.Render: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(cdBundle.RawJSON, &doc); err != nil {
		t.Fatalf("invalid caddy JSON: %v", err)
	}
	rawStr := string(cdBundle.RawJSON)
	for _, must := range []string{
		`"disable": true`,
		`/var/lib/zeropanel/certs/10/fullchain.pem`,
		`"127.0.0.1:4000"`,
		`/.well-known/acme-challenge/*`,
	} {
		if !strings.Contains(rawStr, must) {
			t.Fatalf("caddy JSON missing %q:\n%s", must, rawStr)
		}
	}
}

func TestNginxAndCaddyMultiVersionOptionsAndSHA512Verification(t *testing.T) {
	tmp := t.TempDir()
	plat := platform.Detect(nil)
	ng := nginx.New(plat, nil, tmp, tmp)
	cd := caddy.New(plat, nil, tmp, tmp)

	// 1. Policy "all": vendor / github-release options enabled
	ngAll := ng.VersionOptions("all")
	if len(ngAll) < 3 || !ngAll[0].Supported || ngAll[0].Value != "mainline" {
		t.Fatalf("expected nginx mainline supported under policy=all, got %+v", ngAll)
	}
	cdAll := cd.VersionOptions("all")
	if len(cdAll) < 4 || !cdAll[0].Supported || cdAll[0].Value != "2.9.1" {
		t.Fatalf("expected caddy 2.9.1 supported under policy=all, got %+v", cdAll)
	}

	// 2. Policy "distro_only": external vendor / github-release options disabled, distro supported
	ngDistro := ng.VersionOptions("distro_only")
	for _, opt := range ngDistro {
		if opt.Source == "vendor" && opt.Supported {
			t.Fatalf("expected vendor option %s disabled under distro_only", opt.Value)
		}
		if opt.Value == "distro" && !opt.Supported {
			t.Fatal("expected distro option always supported")
		}
	}
	cdDistro := cd.VersionOptions("distro_only")
	for _, opt := range cdDistro {
		if opt.Source == "github-release" && opt.Supported {
			t.Fatalf("expected github-release option %s disabled under distro_only", opt.Value)
		}
	}

	// 3. Caddy official tarball SHA-512 verification & extraction
	fakeBinary := []byte("#!/bin/sh\necho Caddy v2.9.1\n")
	var tarBuf bytes.Buffer
	gzw := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{
		Name:     "LICENSE",
		Mode:     0o644,
		Size:     3,
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write([]byte("MIT"))
	_ = tw.WriteHeader(&tar.Header{
		Name:     "caddy",
		Mode:     0o755,
		Size:     int64(len(fakeBinary)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(fakeBinary)
	_ = tw.Close()
	_ = gzw.Close()

	tarBytes := tarBuf.Bytes()
	sum512 := sha512.Sum512(tarBytes)
	validChecksums := fmt.Sprintf("%s  caddy_2.9.1_linux_amd64.tar.gz\n", hex.EncodeToString(sum512[:]))

	extracted, err := caddy.VerifyAndExtractCaddyTarball(tarBytes, validChecksums, "caddy_2.9.1_linux_amd64.tar.gz")
	if err != nil {
		t.Fatalf("VerifyAndExtractCaddyTarball failed: %v", err)
	}
	if !bytes.Equal(extracted, fakeBinary) {
		t.Fatalf("extracted binary mismatch: got %q, want %q", string(extracted), string(fakeBinary))
	}

	// Tampered checksum must fail immediately
	badChecksums := strings.Repeat("a", 128) + "  caddy_2.9.1_linux_amd64.tar.gz\n"
	if _, err := caddy.VerifyAndExtractCaddyTarball(tarBytes, badChecksums, "caddy_2.9.1_linux_amd64.tar.gz"); err == nil {
		t.Fatal("expected SHA-512 mismatch error on tampered checksum")
	}
}
