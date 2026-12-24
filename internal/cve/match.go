package cve

import (
	"cmp"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/ports"
)

const certWarning = 14 * 24 * time.Hour

type Finding struct {
	Host       string `json:"host"`
	Severity   string `json:"severity"`
	ID         string `json:"id"`
	Summary    string `json:"summary"`
	Evidence   string `json:"evidence,omitempty"`
	Mitigation string `json:"mitigation"`
}

type rule struct {
	id         string
	severity   string
	summary    string
	mitigation string
	match      func(p crawl.Probe, now time.Time) (string, bool)
}

type exposure struct {
	severity string
	what     string
}

func Match(probes []crawl.Probe, scans []ports.HostScan, now time.Time) []Finding {
	type key struct{ host, id string }
	seen := map[key]struct{}{}
	out := []Finding{}
	add := func(f Finding) {
		k := key{f.Host, f.ID}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, f)
	}

	for _, p := range probes {
		for _, r := range rules {
			if evidence, ok := r.match(p, now); ok {
				add(Finding{Host: p.Host, Severity: r.severity, ID: r.id, Summary: r.summary, Evidence: evidence, Mitigation: r.mitigation})
			}
		}
	}
	for _, h := range scans {
		if h.Note != "" {
			continue
		}
		for _, open := range h.Open {
			if e, ok := exposures[open.Port]; ok {
				add(Finding{
					Host:       h.Host,
					Severity:   e.severity,
					ID:         fmt.Sprintf("PORT-%d-EXPOSED", open.Port),
					Summary:    e.what + " is reachable",
					Evidence:   net.JoinHostPort(h.Addr, strconv.Itoa(open.Port)),
					Mitigation: "Close the port in the firewall or allow only trusted addresses",
				})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(Rank(b.Severity), Rank(a.Severity)),
			cmp.Compare(a.Host, b.Host),
			cmp.Compare(a.ID, b.ID),
		)
	})
	return out
}

func Rank(severity string) int {
	return slices.Index([]string{"info", "low", "medium", "high", "critical"}, severity)
}

var (
	nginxVersion   = regexp.MustCompile(`(?i)nginx/(\d+)\.(\d+)[.\d]*`)
	phpVersion     = regexp.MustCompile(`(?i)PHP/(\d+)\.(\d+)[.\d]*`)
	anyVersion     = regexp.MustCompile(`[/(]\d+(\.\d+)+`)
	frameAncestors = regexp.MustCompile(`(?i)(^|[;,])\s*frame-ancestors\s`)
)

var phpSupport = map[int]int{0: 2023, 1: 2025, 2: 2026, 3: 2027, 4: 2028, 5: 2029, 6: 2030}

var rules = []rule{
	{
		id: "PHP-EOL", severity: "high",
		summary:    "PHP version no longer gets security fixes",
		mitigation: "Upgrade to a supported PHP 8 release",
		match: func(p crawl.Probe, now time.Time) (string, bool) {
			found, major, minor := version(phpVersion, p.Headers["X-Powered-By"])
			last, known := phpSupport[minor]
			return found, found != "" && (major < 8 || major == 8 && known && now.Year() > last)
		},
	},
	{
		id: "PHPMYADMIN-EXPOSED", severity: "high",
		summary:    "phpMyAdmin is reachable",
		mitigation: "Put it behind a VPN or an SSH tunnel",
		match:      uses("phpmyadmin"),
	},
	{
		id: "JENKINS-EXPOSED", severity: "high",
		summary:    "Jenkins is reachable",
		mitigation: "Restrict access with a VPN or an allowlist",
		match:      uses("jenkins"),
	},
	{
		id: "KIBANA-EXPOSED", severity: "medium",
		summary:    "Kibana is reachable",
		mitigation: "Restrict access with a VPN or an allowlist",
		match:      uses("kibana"),
	},
	{
		id: "NGINX-OLD", severity: "medium",
		summary:    "nginx is older than 1.24; distribution packages may carry backported fixes",
		mitigation: "Upgrade to the current stable nginx or confirm that the package is patched",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			found, major, minor := version(nginxVersion, p.Headers["Server"])
			return found, found != "" && (major < 1 || major == 1 && minor < 24)
		},
	},
	{
		id: "CERT-EXPIRED", severity: "medium",
		summary:    "TLS certificate has expired",
		mitigation: "Renew the certificate and automate the renewal",
		match: func(p crawl.Probe, now time.Time) (string, bool) {
			return expiry(p), p.CertExpires != nil && now.After(*p.CertExpires)
		},
	},
	{
		id: "CERT-EXPIRING", severity: "low",
		summary:    "TLS certificate expires within 14 days",
		mitigation: "Check that the automatic renewal works",
		match: func(p crawl.Probe, now time.Time) (string, bool) {
			return expiry(p), p.CertExpires != nil && !now.After(*p.CertExpires) && p.CertExpires.Sub(now) < certWarning
		},
	},
	{
		id: "CERT-MISMATCH", severity: "medium",
		summary:    "TLS certificate is issued for another name",
		mitigation: "Issue a certificate that covers this host",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return p.Cert, p.CertMismatch
		},
	},
	{
		id: "TLS-LEGACY", severity: "medium",
		summary:    "Server supports nothing newer than TLS 1.1",
		mitigation: "Enable TLS 1.2 and 1.3 and turn older versions off",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return p.TLS, p.TLS == "TLS 1.0" || p.TLS == "TLS 1.1"
		},
	},
	{
		id: "HTTP-PLAIN", severity: "low",
		summary:    "Site is served over plain HTTP without a redirect to HTTPS",
		mitigation: "Redirect every HTTP request to HTTPS",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return p.URL, served(p) && !secure(p)
		},
	},
	{
		id: "MISSING-HSTS", severity: "low",
		summary:    "Strict-Transport-Security header is missing",
		mitigation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return "", secure(p) && p.Status < 400 && p.Headers["Strict-Transport-Security"] == ""
		},
	},
	{
		id: "MISSING-CSP", severity: "low",
		summary:    "Content-Security-Policy header is missing",
		mitigation: "Define a policy that fits the application",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return "", served(p) && p.Headers["Content-Security-Policy"] == ""
		},
	},
	{
		id: "MISSING-XFO", severity: "low",
		summary:    "Pages can be framed by other sites",
		mitigation: "Add frame-ancestors to the Content-Security-Policy or X-Frame-Options: DENY",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return "", served(p) && p.Headers["X-Frame-Options"] == "" && !frameAncestors.MatchString(p.Headers["Content-Security-Policy"])
		},
	},
	{
		id: "MISSING-NOSNIFF", severity: "info",
		summary:    "X-Content-Type-Options header is missing",
		mitigation: "Add X-Content-Type-Options: nosniff",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			first, _, _ := strings.Cut(p.Headers["X-Content-Type-Options"], ",")
			return "", served(p) && !strings.EqualFold(strings.TrimSpace(first), "nosniff")
		},
	},
	{
		id: "VERSION-LEAK", severity: "info",
		summary:    "Server header tells the product version",
		mitigation: "Configure the server to hide its version",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			return p.Server, anyVersion.MatchString(p.Server)
		},
	},
	{
		id: "EXPRESS-DISCLOSURE", severity: "info",
		summary:    "X-Powered-By tells that the site runs on Express",
		mitigation: "Set app.disable('x-powered-by')",
		match:      uses("express"),
	},
	{
		id: "GRAFANA-EXPOSED", severity: "info",
		summary:    "Grafana is reachable",
		mitigation: "Check the version against the Grafana security advisories and restrict access",
		match:      uses("grafana"),
	},
	{
		id: "WP-LOGIN-EXPOSED", severity: "info",
		summary:    "Site opens on the WordPress login page",
		mitigation: "Restrict it by address or require a second factor",
		match: func(p crawl.Probe, _ time.Time) (string, bool) {
			page := cmp.Or(p.RedirectsTo, p.FinalURL)
			return page, strings.Contains(page, "/wp-login.php")
		},
	},
}

var exposures = map[int]exposure{
	23:    {"medium", "Telnet"},
	445:   {"high", "SMB file sharing"},
	1433:  {"medium", "SQL Server"},
	1521:  {"medium", "Oracle Database"},
	2375:  {"critical", "Docker API port without TLS"},
	2379:  {"high", "etcd"},
	3306:  {"medium", "MySQL"},
	3389:  {"medium", "Remote Desktop"},
	5432:  {"medium", "PostgreSQL"},
	5900:  {"medium", "VNC"},
	5984:  {"high", "CouchDB"},
	6379:  {"high", "Redis"},
	9200:  {"high", "Elasticsearch"},
	10250: {"high", "Kubelet API"},
	11211: {"high", "Memcached"},
	27017: {"high", "MongoDB"},
}

func uses(tech string) func(crawl.Probe, time.Time) (string, bool) {
	return func(p crawl.Probe, _ time.Time) (string, bool) {
		return p.URL, slices.Contains(p.Tech, tech)
	}
}

func version(pattern *regexp.Regexp, value string) (string, int, int) {
	m := pattern.FindStringSubmatch(value)
	if m == nil {
		return "", 0, 0
	}
	major, errMajor := strconv.Atoi(m[1])
	minor, errMinor := strconv.Atoi(m[2])
	if errMajor != nil || errMinor != nil {
		return "", 0, 0
	}
	return m[0], major, minor
}

func expiry(p crawl.Probe) string {
	if p.CertExpires == nil {
		return ""
	}
	return p.CertExpires.UTC().Format(time.DateOnly)
}

func secure(p crawl.Probe) bool {
	return strings.HasPrefix(p.URL, "https://")
}

func served(p crawl.Probe) bool {
	return p.Status >= 200 && p.Status < 300
}
