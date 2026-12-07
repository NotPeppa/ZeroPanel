package system_test

import (
	"strings"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/system"
	"github.com/NotPeppa/ZeroPanel/internal/system/cron"
	"github.com/NotPeppa/ZeroPanel/internal/system/fw"
	"github.com/NotPeppa/ZeroPanel/internal/system/svc"
	"github.com/NotPeppa/ZeroPanel/internal/system/user"
)

func TestParseOSReleaseMatrix(t *testing.T) {
	rocky9 := `ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.4"
PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"`
	info := system.ParseOSRelease(rocky9, "amd64")
	if !info.Supported || info.Family != "rhel" || info.MajorVersion != 9 {
		t.Fatalf("expected Rocky 9 supported, got %+v", info)
	}

	centos7 := `ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="7"
PRETTY_NAME="CentOS Linux 7 (Core)"`
	c7 := system.ParseOSRelease(centos7, "amd64")
	if c7.Supported {
		t.Fatalf("expected CentOS 7 EOL to be rejected, got %+v", c7)
	}

	alpine320 := `ID=alpine
VERSION_ID=3.20.3
PRETTY_NAME="Alpine Linux v3.20"`
	alp := system.ParseOSRelease(alpine320, "arm64")
	if !alp.Supported || alp.Family != "alpine" {
		t.Fatalf("expected Alpine 3.20 arm64 supported, got %+v", alp)
	}

	alpine316 := `ID=alpine
VERSION_ID=3.16.0
PRETTY_NAME="Alpine Linux v3.16"`
	if system.ParseOSRelease(alpine316, "amd64").Supported {
		t.Fatal("expected Alpine 3.16 (< 3.18) to be rejected")
	}
}

func TestServiceUnitTemplates(t *testing.T) {
	spec := system.ServiceSpec{
		Name:        "zeropanel",
		Description: "ZeroPanel",
		Binary:      "/usr/local/bin/zp",
		Args:        []string{"serve"},
		LogPath:     "/var/log/zeropanel/stdout.log",
	}
	unit := svc.RenderSystemdUnit(spec)
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/zp serve") || !strings.Contains(unit, "Restart=always") {
		t.Fatalf("unexpected systemd unit:\n%s", unit)
	}
	openrc := svc.RenderOpenRCScript(spec)
	if !strings.Contains(openrc, "#!/sbin/openrc-run") || !strings.Contains(openrc, `supervisor="supervise-daemon"`) {
		t.Fatalf("unexpected openrc script:\n%s", openrc)
	}
}

func TestAlpineCronManagedBlockPreservesUserLines(t *testing.T) {
	orig := "0 2 * * * /usr/local/bin/my-backup.sh\n"
	out1 := cron.ReplaceManagedBlock(orig, []system.CronEntry{
		{ID: 1, Schedule: "*/5 * * * *", Command: "/usr/local/bin/zp cron-run 1"},
	})
	out2 := cron.ReplaceManagedBlock(out1, []system.CronEntry{
		{ID: 2, Schedule: "0 3 * * *", Command: "/usr/local/bin/zp cron-run 2"},
	})
	if !strings.Contains(out2, "/usr/local/bin/my-backup.sh") {
		t.Fatal("lost user crontab entry")
	}
	if strings.Contains(out2, "cron-run 1") || !strings.Contains(out2, "cron-run 2") {
		t.Fatalf("managed block not replaced cleanly:\n%s", out2)
	}
}

func TestValidateSiteUserForbiddenList(t *testing.T) {
	um := user.NewManager("rhel", nil)
	for _, forbidden := range []string{"root", "nginx", "www-data", "caddy", "zeropanel"} {
		if err := um.ValidateSiteUser(forbidden); err == nil {
			t.Fatalf("expected %q to be forbidden for running websites", forbidden)
		}
	}
	if err := um.ValidateSiteUser("zp_blog"); err != nil {
		t.Fatalf("expected zp_blog to be allowed: %v", err)
	}
}

func TestFirewallDualProtoAndSelectableCandidatesMatrix(t *testing.T) {
	for _, in := range []string{"tcp+udp", "TCP/UDP", "both", "UDP+TCP"} {
		norm, err := fw.NormalizeProto(in)
		if err != nil || norm != "tcp+udp" {
			t.Fatalf("NormalizeProto(%q) = (%q, %v), want tcp+udp", in, norm, err)
		}
		expanded := fw.ExpandProtos(norm)
		if len(expanded) != 2 || expanded[0] != "tcp" || expanded[1] != "udp" {
			t.Fatalf("ExpandProtos(%q) = %v, want [tcp udp]", norm, expanded)
		}
		if !fw.ProtoIncludesTCP(norm) {
			t.Fatalf("expected ProtoIncludesTCP(%q) == true", norm)
		}
	}
	if fw.ProtoIncludesTCP("udp") {
		t.Fatal("expected ProtoIncludesTCP(udp) == false")
	}

	// Debian: all 4 backends supported, ufw recommended by default
	debCands := fw.ListCandidates(system.OSInfo{OS: "linux", Family: "debian", InitSystem: "systemd"})
	supCount := 0
	recID := ""
	for _, c := range debCands {
		if c.Supported {
			supCount++
		}
		if c.Recommended {
			recID = c.ID
		}
	}
	if supCount != 4 || recID != "ufw" {
		t.Fatalf("expected 4 selectable backends on Debian with ufw recommended, got count=%d rec=%q (%+v)", supCount, recID, debCands)
	}

	// Alpine OpenRC: ufw, nftables, iptables selectable; firewalld disabled (no systemd); nftables recommended
	alpCands := fw.ListCandidates(system.OSInfo{OS: "linux", Family: "alpine", InitSystem: "openrc"})
	for _, c := range alpCands {
		if c.ID == "firewalld" && c.Supported {
			t.Fatal("expected firewalld unsupported on Alpine OpenRC")
		}
		if (c.ID == "nftables" || c.ID == "ufw" || c.ID == "iptables") && !c.Supported {
			t.Fatalf("expected %s selectable on Alpine, got %+v", c.ID, c)
		}
	}
}
