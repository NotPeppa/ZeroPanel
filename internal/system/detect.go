package system

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

func DetectOS() OSInfo {
	info := OSInfo{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	if runtime.GOOS != "linux" {
		info.Distro = runtime.GOOS
		info.Family = runtime.GOOS
		info.PrettyName = fmt.Sprintf("%s/%s (dev)", runtime.GOOS, runtime.GOARCH)
		info.InitSystem = "none"
		info.Supported = false
		info.UnsupportedReason = fmt.Sprintf("ZeroPanel production target is Linux; running on %s", runtime.GOOS)
		return info
	}

	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		raw, _ = os.ReadFile("/usr/lib/os-release")
	}
	info = ParseOSRelease(string(raw), runtime.GOARCH)
	info.InitSystem = DetectInitSystem()
	return info
}

// ParseOSRelease parses /etc/os-release content and validates platform support per §2.
func ParseOSRelease(content, arch string) OSInfo {
	kv := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
		kv[k] = v
	}

	id := strings.ToLower(kv["ID"])
	idLike := strings.ToLower(kv["ID_LIKE"])
	ver := kv["VERSION_ID"]
	pretty := kv["PRETTY_NAME"]
	if pretty == "" {
		pretty = strings.TrimSpace(kv["NAME"] + " " + ver)
	}

	major := parseMajorVersion(ver)
	family := classifyFamily(id, idLike)

	info := OSInfo{
		OS:           "linux",
		Distro:       id,
		Family:       family,
		Version:      ver,
		MajorVersion: major,
		PrettyName:   pretty,
		Arch:         arch,
		Supported:    true,
	}

	if arch != "amd64" && arch != "arm64" {
		info.Supported = false
		info.UnsupportedReason = fmt.Sprintf("unsupported CPU architecture %q (supported: amd64, arm64)", arch)
		return info
	}

	switch family {
	case "rhel":
		if major > 0 && major < 8 {
			info.Supported = false
			info.UnsupportedReason = fmt.Sprintf("%s (version %s) is EOL and explicitly unsupported; RHEL-family 8+ required", pretty, ver)
		}
	case "alpine":
		minor := parseMinorVersion(ver)
		if major > 0 && (major < 3 || (major == 3 && minor < 18)) {
			info.Supported = false
			info.UnsupportedReason = fmt.Sprintf("Alpine %s is unsupported; Alpine >= 3.18 required", ver)
		}
	case "debian":
		if id == "debian" && major > 0 && major < 11 {
			info.Supported = false
			info.UnsupportedReason = fmt.Sprintf("Debian %s is unsupported; Debian >= 11 required", ver)
		}
		if id == "ubuntu" && major > 0 && major < 20 {
			info.Supported = false
			info.UnsupportedReason = fmt.Sprintf("Ubuntu %s is unsupported; Ubuntu >= 20.04 required", ver)
		}
	default:
		info.Supported = false
		info.UnsupportedReason = fmt.Sprintf("distribution %q is not in supported matrix (RHEL/Rocky/Alma/CentOS Stream 8+, Alpine 3.18+, Debian 11+, Ubuntu 20.04+)", pretty)
	}

	return info
}

func classifyFamily(id, idLike string) string {
	switch id {
	case "alpine":
		return "alpine"
	case "debian", "ubuntu":
		return "debian"
	case "rhel", "rocky", "almalinux", "centos", "ol", "fedora":
		return "rhel"
	}
	if strings.Contains(idLike, "rhel") || strings.Contains(idLike, "centos") || strings.Contains(idLike, "fedora") {
		return "rhel"
	}
	if strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu") {
		return "debian"
	}
	if strings.Contains(idLike, "alpine") {
		return "alpine"
	}
	return "unknown"
}

func parseMajorVersion(ver string) int {
	if ver == "" {
		return 0
	}
	parts := strings.Split(ver, ".")
	n, _ := strconv.Atoi(parts[0])
	return n
}

func parseMinorVersion(ver string) int {
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(parts[1])
	return n
}

func DetectInitSystem() string {
	if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
		return "systemd"
	}
	if st, err := os.Stat("/run/openrc"); err == nil && st.IsDir() {
		return "openrc"
	}
	if _, err := os.Stat("/sbin/openrc-run"); err == nil {
		return "openrc"
	}
	return "none"
}
