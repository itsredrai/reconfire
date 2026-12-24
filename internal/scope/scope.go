package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

var ErrPrivate = errors.New("private address")

var label = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
	internal  = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("fec0::/10"),
	}
)

func Normalize(raw string) (string, error) {
	target := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return "", fmt.Errorf("invalid target %q", raw)
		}
		target = u.Host
	}
	target, _, _ = strings.Cut(target, "/")
	if host, _, err := net.SplitHostPort(target); err == nil {
		target = host
	}
	target = trim(target)
	if _, err := netip.ParseAddr(target); err == nil {
		return "", fmt.Errorf("invalid target %q: expected a domain, got an IP address", raw)
	}
	if !ValidHost(target) {
		return "", fmt.Errorf("invalid target %q: expected a domain such as example.com", raw)
	}
	return target, nil
}

func Clean(host, target string) (string, bool) {
	host = trim(strings.ToLower(strings.TrimSpace(host)))
	if !strings.HasSuffix(host, "."+target) || !ValidHost(host) {
		return "", false
	}
	return host, true
}

func ValidHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}

func Public(addr netip.Addr) bool {
	addr = embedded(addr.WithZone("").Unmap())
	return addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!slices.ContainsFunc(internal, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func embedded(addr netip.Addr) netip.Addr {
	b := addr.As16()
	switch {
	case nat64.Contains(addr):
		return netip.AddrFrom4([4]byte(b[12:]))
	case sixToFour.Contains(addr):
		return netip.AddrFrom4([4]byte(b[2:6]))
	}
	return addr
}

func Absolute(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return address
	}
	return net.JoinHostPort(strings.TrimSuffix(host, ".")+".", port)
}

func Dialer(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, Control: Guard(allowPrivate)}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func Guard(allowPrivate bool) func(network, address string, conn syscall.RawConn) error {
	if allowPrivate {
		return nil
	}
	return func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !Public(target.Addr()) {
			return ErrPrivate
		}
		return nil
	}
}

func trim(host string) string {
	return strings.TrimSuffix(strings.TrimPrefix(host, "*."), ".")
}
