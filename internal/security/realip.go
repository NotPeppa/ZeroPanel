package security

import (
	"net"
	"net/http"
	"strings"
)

var cloudflareNets []*net.IPNet

func init() {
	cidrs := []string{
		// Cloudflare official IPv4 edge ranges
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// Cloudflare official IPv6 edge ranges
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
	for _, raw := range cidrs {
		if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
			cloudflareNets = append(cloudflareNets, ipNet)
		}
	}
}

// IsCloudflareIP reports whether ip belongs to an official Cloudflare CDN edge range.
func IsCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range cloudflareNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ExtractRemoteHost splits host from "host:port" or returns rawAddr if no port is present.
func ExtractRemoteHost(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	return strings.Trim(remoteAddr, "[]")
}

// ExtractRealClientIP resolves the authentic client IP assuming loopback peers are trusted local reverse proxies.
// For default-deny hardening against local untrusted processes spoofing X-Real-IP/XFF, use ExtractRealClientIPWithTrust.
func ExtractRealClientIP(r *http.Request) string {
	return ExtractRealClientIPWithTrust(r, true)
}

// ExtractRealClientIPWithTrust resolves the authentic client IP for an incoming HTTP request:
//   - Direct external TCP peers (`!ip.IsLoopback()`) NEVER trust client-supplied X-Real-IP / X-Forwarded-For headers
//     (preventing IP-whitelist or audit-log spoofing), except CF-Connecting-IP when the TCP peer itself is a Cloudflare edge IP.
//   - Loopback peers (`127.0.0.0/8` or `::1`) ONLY unwrap proxy forwarding headers when trustLoopbackProxy is explicitly enabled
//     (preventing local unprivileged site users/webshells from spoofing X-Real-IP to bypass IP allowlists or rate limits).
func ExtractRealClientIPWithTrust(r *http.Request, trustLoopbackProxy bool) string {
	if r == nil {
		return ""
	}
	directHost := ExtractRemoteHost(r.RemoteAddr)
	directIP := parseCleanIP(directHost)
	if directIP == nil {
		return directHost
	}

	if !directIP.IsLoopback() {
		if IsCloudflareIP(directIP) {
			if cfIP := parseCleanIP(r.Header.Get("CF-Connecting-IP")); cfIP != nil && !cfIP.IsLoopback() {
				return canonicalIP(cfIP)
			}
		}
		return canonicalIP(directIP)
	}

	if !trustLoopbackProxy {
		return canonicalIP(directIP)
	}

	// Request arrived from a local reverse proxy (127.0.0.1 / ::1).
	var proxyPeerIP net.IP
	if rip := parseCleanIP(r.Header.Get("X-Real-IP")); rip != nil && !rip.IsLoopback() {
		proxyPeerIP = rip
	} else {
		proxyPeerIP = rightmostNonLoopbackXFF(r.Header.Values("X-Forwarded-For"))
	}

	if proxyPeerIP != nil {
		if IsCloudflareIP(proxyPeerIP) {
			if cfIP := parseCleanIP(r.Header.Get("CF-Connecting-IP")); cfIP != nil && !cfIP.IsLoopback() {
				return canonicalIP(cfIP)
			}
			if xffClient := rightmostNonCloudflareXFF(r.Header.Values("X-Forwarded-For")); xffClient != nil {
				return canonicalIP(xffClient)
			}
		}
		return canonicalIP(proxyPeerIP)
	}

	// Local tunnel daemon (e.g. cloudflared -> 127.0.0.1:9800) setting CF-Connecting-IP directly.
	if cfIP := parseCleanIP(r.Header.Get("CF-Connecting-IP")); cfIP != nil && !cfIP.IsLoopback() {
		return canonicalIP(cfIP)
	}

	return canonicalIP(directIP)
}

func rightmostNonLoopbackXFF(values []string) net.IP {
	for i := len(values) - 1; i >= 0; i-- {
		parts := strings.Split(values[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			if ip := parseCleanIP(parts[j]); ip != nil && !ip.IsLoopback() {
				return ip
			}
		}
	}
	return nil
}

func rightmostNonCloudflareXFF(values []string) net.IP {
	for i := len(values) - 1; i >= 0; i-- {
		parts := strings.Split(values[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			if ip := parseCleanIP(parts[j]); ip != nil && !ip.IsLoopback() && !IsCloudflareIP(ip) {
				return ip
			}
		}
	}
	return nil
}

func parseCleanIP(raw string) net.IP {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	s = strings.Trim(s, "[]")
	if zoneIdx := strings.IndexByte(s, '%'); zoneIdx > 0 {
		s = s[:zoneIdx]
	}
	return net.ParseIP(s)
}

func canonicalIP(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.String()
}
