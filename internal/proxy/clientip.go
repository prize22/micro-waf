package proxy

import (
	"net"
	"net/http"
	"strings"
)

// TrustedProxies holds parsed CIDRs for trusted edge proxies.
type TrustedProxies struct {
	nets []*net.IPNet
}

// ParseTrustedProxies parses CIDR strings. It assumes validation has
// already rejected invalid CIDRs and catch-all ranges; it still returns
// errors defensively.
func ParseTrustedProxies(cidrs []string) (*TrustedProxies, error) {
	tp := &TrustedProxies{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			// allow bare IP
			ip := ParseIP(c)
			if ip == nil {
				return nil, &net.ParseError{Type: "CIDR address", Text: c}
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		tp.nets = append(tp.nets, n)
	}
	return tp, nil
}

// IsTrusted reports whether ip is inside a trusted proxy range.
func (tp *TrustedProxies) IsTrusted(ip net.IP) bool {
	if tp == nil || ip == nil {
		return false
	}
	ip = NormalizeIP(ip)
	for _, n := range tp.nets {
		if n.Contains(ip) {
			return true
		}
		// Handle v4-mapped comparisons.
		if ip4 := ip.To4(); ip4 != nil && n.Contains(ip4) {
			return true
		}
	}
	return false
}

// ExtractClientIP returns the effective client IP for policy decisions.
//
// Security rule: forwarding headers are trusted ONLY when the immediate
// peer (remoteAddr) is inside trustedProxies. Otherwise the peer IP is
// returned and XFF/CF-Connecting-IP are ignored to prevent spoofing.
func ExtractClientIP(remoteAddr string, headers http.Header, trusted *TrustedProxies) string {
	peerIP := ParseRemoteAddr(remoteAddr)
	peerStr := ""
	if peerIP != nil {
		peerStr = peerIP.String()
	} else {
		peerStr = strings.TrimSpace(remoteAddr)
	}

	if trusted == nil || !trusted.IsTrusted(peerIP) {
		return peerStr
	}

	// Trusted peer: prefer CF-Connecting-IP when present and valid.
	if cf := strings.TrimSpace(headers.Get("CF-Connecting-IP")); cf != "" {
		if ip := ParseIP(cf); ip != nil {
			return ip.String()
		}
	}

	// Fall back to XFF: right-to-left, strip trusted hops.
	xff := headers.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return peerStr
	}
	// Collect all IPs in order left-to-right.
	var chain []net.IP
	for _, part := range xff {
		for _, item := range strings.Split(part, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if ip := ParseIP(item); ip != nil {
				chain = append(chain, ip)
			}
			// invalid entries are ignored (cannot be trusted)
		}
	}
	if len(chain) == 0 {
		return peerStr
	}
	// Walk right-to-left stripping trusted proxies.
	for i := len(chain) - 1; i >= 0; i-- {
		ip := chain[i]
		if !trusted.IsTrusted(ip) {
			return ip.String()
		}
	}
	// All trusted (unusual) — return leftmost.
	return chain[0].String()
}

// ParseRemoteAddr extracts an IP from net/http RemoteAddr ("ip:port" or "[ip]:port").
func ParseRemoteAddr(remoteAddr string) net.IP {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return ParseIP(host)
	}
	// Maybe bare IP.
	return ParseIP(remoteAddr)
}

// ParseIP parses an IP string, normalizing IPv4-mapped IPv6 to IPv4.
func ParseIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// Strip brackets/port if present.
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		}
	} else if strings.Count(s, ":") == 1 {
		// maybe host:port for IPv4
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	ip := net.ParseIP(s)
	return NormalizeIP(ip)
}

// NormalizeIP maps IPv4-mapped IPv6 addresses to IPv4.
func NormalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}
