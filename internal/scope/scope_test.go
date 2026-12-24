package scope

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	good := map[string]string{
		"example.com":                      "example.com",
		"  Example.COM.  ":                 "example.com",
		"https://example.com/path?q=1":     "example.com",
		"http://user:pw@example.com:8080/": "example.com",
		"example.com:443":                  "example.com",
		"*.example.com":                    "example.com",
		"xn--e1afmkfd.xn--p1ai":            "xn--e1afmkfd.xn--p1ai",
	}
	for raw, want := range good {
		got, err := Normalize(raw)
		if err != nil || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "localhost", "192.0.2.1", "http://[::1]/", "exa mple.com", "example.com&output=x", "-a.com", "a..com"} {
		if got, err := Normalize(raw); err == nil {
			t.Errorf("Normalize(%q) = %q, want an error", raw, got)
		}
	}
}

func TestClean(t *testing.T) {
	good := map[string]string{
		"API.example.com":     "api.example.com",
		"*.dev.example.com":   "dev.example.com",
		"_dmarc.example.com.": "_dmarc.example.com",
	}
	for raw, want := range good {
		if got, ok := Clean(raw, "example.com"); !ok || got != want {
			t.Errorf("Clean(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "example.com", "notexample.com", "example.com.evil.test", "admin@mail.example.com", "a.*.example.com", "a b.example.com"} {
		if got, ok := Clean(raw, "example.com"); ok {
			t.Errorf("Clean(%q) = %q, want it dropped", raw, got)
		}
	}
}

func TestPublic(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":              true,
		"2606:4700:4700::1111": true,
		"127.0.0.1":            false,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.3.1":          false,
		"169.254.169.254":      false,
		"100.64.0.1":           false,
		"0.0.0.0":              false,
		"::1":                  false,
		"fd00::1":              false,
		"::ffff:127.0.0.1":     false,
		"64:ff9b::808:808":     true,
		"64:ff9b::a00:1":       false,
		"64:ff9b:1::c0a8:101":  false,
		"2002:808:808::1":      true,
		"2002:c0a8:101::1":     false,
		"::127.0.0.1":          false,
		"fec0::1":              false,
		"fe80::1%eth0":         false,
	}
	for raw, want := range cases {
		if got := Public(netip.MustParseAddr(raw)); got != want {
			t.Errorf("Public(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestAbsolute(t *testing.T) {
	cases := map[string]string{
		"www.example.com:443":  "www.example.com.:443",
		"www.example.com.:443": "www.example.com.:443",
		"192.0.2.1:80":         "192.0.2.1:80",
		"[2001:db8::1]:80":     "[2001:db8::1]:80",
	}
	for address, want := range cases {
		if got := Absolute(address); got != want {
			t.Errorf("Absolute(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestDialerEndsSilentConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Dialer(time.Second, false)(context.Background(), "tcp", l.Addr().String()); !errors.Is(err, ErrPrivate) {
		t.Errorf("private address: %v, want ErrPrivate", err)
	}
	conn, err := Dialer(100*time.Millisecond, true)(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("silent connection: %v, want a deadline", err)
	}
}

func TestGuard(t *testing.T) {
	if Guard(true) != nil {
		t.Error("Guard(true) must not restrict anything")
	}
	guard := Guard(false)
	if err := guard("tcp", "127.0.0.1:80", nil); !errors.Is(err, ErrPrivate) {
		t.Errorf("loopback: %v, want ErrPrivate", err)
	}
	if err := guard("tcp", "[2606:4700:4700::1111]:443", nil); err != nil {
		t.Errorf("public address: %v", err)
	}
}
