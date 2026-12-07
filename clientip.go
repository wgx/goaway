package goaway

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// RemoteIP resolves the peer address without using forwarding headers.
func RemoteIP(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("goaway: parse remote address: %w", err)
	}
	return netip.ParseAddr(host)
}

func normalizeIP(ip netip.Addr) netip.Addr {
	return ip.WithZone("").Unmap()
}

func parsePrefixes(label string, values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("goaway: %s: %w", label, err)
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func containsIP(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *Guard) resolveIP(r *http.Request) netip.Addr {
	resolver := g.cfg.ResolveClientIP
	if resolver == nil {
		resolver = RemoteIP
	}
	ip, err := resolver(r)
	if err != nil {
		return netip.Addr{}
	}
	return normalizeIP(ip)
}
