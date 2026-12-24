package cve

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/ports"
)

var now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func hardened() map[string]string {
	return map[string]string{
		"Strict-Transport-Security": "max-age=31536000",
		"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options":    "nosniff",
	}
}

func site(change func(*crawl.Probe)) crawl.Probe {
	p := crawl.Probe{URL: "https://a.test", Host: "a.test", Status: 200, TLS: "TLS 1.3", Headers: hardened()}
	change(&p)
	return p
}

func ids(found []Finding) []string {
	out := []string{}
	for _, f := range found {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return out
}

func TestRules(t *testing.T) {
	past, soon, later := now.Add(-time.Hour), now.Add(48*time.Hour), now.Add(90*24*time.Hour)
	cases := []struct {
		name  string
		probe crawl.Probe
		want  []string
	}{
		{"hardened site", site(func(p *crawl.Probe) { p.CertExpires = &later }), []string{}},
		{"no headers", site(func(p *crawl.Probe) { p.Headers = map[string]string{} }), []string{"MISSING-CSP", "MISSING-HSTS", "MISSING-NOSNIFF", "MISSING-XFO"}},
		{"frame options instead of csp", site(func(p *crawl.Probe) {
			p.Headers["Content-Security-Policy"] = "default-src 'self'"
			p.Headers["X-Frame-Options"] = "DENY"
		}), []string{}},
		{"redirect to https", site(func(p *crawl.Probe) {
			p.URL, p.Status, p.Headers = "http://a.test", 301, map[string]string{}
		}), []string{}},
		{"plain http", site(func(p *crawl.Probe) { p.URL = "http://a.test" }), []string{"HTTP-PLAIN"}},
		{"error page", site(func(p *crawl.Probe) { p.Status, p.Headers = 502, map[string]string{} }), []string{}},
		{"old nginx", site(func(p *crawl.Probe) {
			p.Server = "nginx/1.9.15"
			p.Headers["Server"] = p.Server
		}), []string{"NGINX-OLD", "VERSION-LEAK"}},
		{"new nginx", site(func(p *crawl.Probe) {
			p.Server = "nginx/1.29.1"
			p.Headers["Server"] = p.Server
		}), []string{"VERSION-LEAK"}},
		{"nginx without a version", site(func(p *crawl.Probe) {
			p.Server = "nginx"
			p.Headers["Server"] = p.Server
		}), []string{}},
		{"policy in a second header", site(func(p *crawl.Probe) {
			p.Headers["Content-Security-Policy"] = "default-src 'self', frame-ancestors 'none'"
			p.Headers["X-Content-Type-Options"] = "nosniff, nosniff"
		}), []string{}},
		{"version in brackets", site(func(p *crawl.Probe) { p.Server = "Jetty(9.4.43.v20210629)" }), []string{"VERSION-LEAK"}},
		{"php 7.4", site(func(p *crawl.Probe) { p.Headers["X-Powered-By"] = "PHP/7.4.33" }), []string{"PHP-EOL"}},
		{"php 8.1", site(func(p *crawl.Probe) { p.Headers["X-Powered-By"] = "PHP/8.1.30" }), []string{"PHP-EOL"}},
		{"php 8.2", site(func(p *crawl.Probe) { p.Headers["X-Powered-By"] = "PHP/8.2.30" }), []string{}},
		{"php 9.0", site(func(p *crawl.Probe) { p.Headers["X-Powered-By"] = "PHP/9.0.1" }), []string{}},
		{"expired", site(func(p *crawl.Probe) { p.CertExpires = &past }), []string{"CERT-EXPIRED"}},
		{"expiring", site(func(p *crawl.Probe) { p.CertExpires = &soon }), []string{"CERT-EXPIRING"}},
		{"other name", site(func(p *crawl.Probe) { p.CertMismatch = true }), []string{"CERT-MISMATCH"}},
		{"old tls", site(func(p *crawl.Probe) { p.TLS = "TLS 1.0" }), []string{"TLS-LEGACY"}},
		{"panels", site(func(p *crawl.Probe) { p.Tech = []string{"grafana", "jenkins", "phpmyadmin"} }), []string{"GRAFANA-EXPOSED", "JENKINS-EXPOSED", "PHPMYADMIN-EXPOSED"}},
		{"wordpress login", site(func(p *crawl.Probe) { p.FinalURL = "https://a.test/wp-login.php?redirect_to=x" }), []string{"WP-LOGIN-EXPOSED"}},
	}
	for _, c := range cases {
		if got := ids(Match([]crawl.Probe{c.probe}, nil, now)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPHPSupportEndsWithTheYear(t *testing.T) {
	p := site(func(p *crawl.Probe) { p.Headers["X-Powered-By"] = "PHP/8.2.30" })
	if got := ids(Match([]crawl.Probe{p}, nil, now.AddDate(1, 0, 0))); !reflect.DeepEqual(got, []string{"PHP-EOL"}) {
		t.Errorf("got %v", got)
	}
}

func TestPorts(t *testing.T) {
	scans := []ports.HostScan{
		{Host: "a.test", Addr: "2001:db8::1", Open: []ports.Result{{Port: 6379}}},
		{Host: "b.test", Addr: "192.0.2.1", Note: ports.Everything, Open: []ports.Result{{Port: 2375}}},
	}
	got := Match(nil, scans, now)
	if len(got) != 1 || got[0].Evidence != "[2001:db8::1]:6379" {
		t.Errorf("got %+v", got)
	}
}

func TestMatchSortsAndDropsRepeats(t *testing.T) {
	leaky := site(func(p *crawl.Probe) { p.Server = "Apache/2.4.41" })
	again := leaky
	again.URL, again.Status = "http://a.test", 301
	scans := []ports.HostScan{{Host: "b.test", Addr: "192.0.2.1", Open: []ports.Result{{Port: 443}, {Port: 6379}, {Port: 2375}}}}
	got := Match([]crawl.Probe{leaky, again}, scans, now)
	var order []string
	for _, f := range got {
		order = append(order, f.Severity+" "+f.ID)
	}
	want := []string{"critical PORT-2375-EXPOSED", "high PORT-6379-EXPOSED", "info VERSION-LEAK"}
	if !reflect.DeepEqual(order, want) {
		t.Errorf("got %v, want %v", order, want)
	}
	if got[1].Evidence != "192.0.2.1:6379" {
		t.Errorf("evidence %q", got[1].Evidence)
	}
}

func TestEverySeverityIsKnown(t *testing.T) {
	for _, r := range rules {
		if Rank(r.severity) < 0 {
			t.Errorf("%s: %q", r.id, r.severity)
		}
	}
	for port, e := range exposures {
		if Rank(e.severity) < 0 {
			t.Errorf("%d: %q", port, e.severity)
		}
	}
}
