package pool

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	prefixCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	prefixNAT64 = netip.MustParsePrefix("64:ff9b::/96")
)

// isBlockedPrivateAddr reports whether addr targets loopback, private RFC1918/ULA,
// link-local (including cloud metadata 169.254.169.254), CGNAT, multicast, unspecified,
// or IPv4-mapped/NAT64-embedded private addresses.
func isBlockedPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	if prefixCGNAT.Contains(a) {
		return true
	}
	if a.Is6() && prefixNAT64.Contains(a) {
		raw := a.As16()
		embedded := netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
		return isBlockedPrivateAddr(embedded)
	}
	return false
}

// safeDialContext resolves DNS upfront, rejects any private/loopback/metadata IP
// (blocking SSRF, IPv4-mapped IPv6 bypasses, and DNS rebinding TOCTOU), and dials the exact validated IP.
func safeDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("ssrf guard: invalid dial address %q: %w", addr, err)
		}
		cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
		if ip, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
			if isBlockedPrivateAddr(ip) {
				return nil, fmt.Errorf("ssrf guard: blocked connection to private/local IP %s", ip.Unmap().String())
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", cleanHost)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("ssrf guard: host %q resolved to no IP addresses", cleanHost)
		}
		// Reject if ANY resolved address is private/local to defeat dual-record DNS rebinding.
		for _, ip := range addrs {
			if isBlockedPrivateAddr(ip) {
				return nil, fmt.Errorf("ssrf guard: host %q resolved to blocked private/local IP %s", cleanHost, ip.Unmap().String())
			}
		}

		var lastErr error
		for _, ip := range addrs {
			conn, dErr := base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}
}
