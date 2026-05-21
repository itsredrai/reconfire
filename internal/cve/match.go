package cve

import (
	"regexp"
	"strings"

	"github.com/hautry/reconfire/internal/crawl"
)

type Finding struct {
	Host        string
	Tech        string
	Severity    string
	ID          string
	Summary     string
	Mitigation  string
}

type rule struct {
	tech     string
	pattern  *regexp.Regexp
	header   string
	id       string
	severity string
	summary  string
	mitig    string
}

func Match(probes []crawl.Probe) []Finding {
	rules := builtinRules()
	out := []Finding{}
	for _, p := range probes {
		joined := strings.ToLower(joinHeaders(p.Headers))
		for _, r := range rules {
			if r.header != "" {
				v := p.Headers[r.header]
				if v == "" {
					continue
				}
				if r.pattern.MatchString(v) {
					out = append(out, Finding{Host: p.Host, Tech: r.tech, ID: r.id, Severity: r.severity, Summary: r.summary, Mitigation: r.mitig})
				}
				continue
			}
			if r.tech != "" && !contains(p.Tech, r.tech) {
				continue
			}
			if r.pattern == nil || r.pattern.MatchString(joined) {
				out = append(out, Finding{Host: p.Host, Tech: r.tech, ID: r.id, Severity: r.severity, Summary: r.summary, Mitigation: r.mitig})
			}
		}
		if v := p.Headers["X-Frame-Options"]; v == "" {
			out = append(out, Finding{Host: p.Host, Severity: "low", ID: "MISSING-XFO", Summary: "X-Frame-Options header is missing", Mitigation: "Add X-Frame-Options: DENY or use Content-Security-Policy frame-ancestors"})
		}
		if v := p.Headers["Strict-Transport-Security"]; v == "" && strings.HasPrefix(p.URL, "https") {
			out = append(out, Finding{Host: p.Host, Severity: "low", ID: "MISSING-HSTS", Summary: "HSTS header missing on HTTPS site", Mitigation: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"})
		}
		if v := p.Headers["Content-Security-Policy"]; v == "" {
			out = append(out, Finding{Host: p.Host, Severity: "low", ID: "MISSING-CSP", Summary: "Content-Security-Policy header missing", Mitigation: "Define a CSP appropriate to the application"})
		}
		if v := p.Headers["Server"]; strings.Contains(strings.ToLower(v), "version=") {
			out = append(out, Finding{Host: p.Host, Severity: "info", ID: "VERSION-LEAK", Summary: "Server header leaks version: " + v, Mitigation: "Configure server to hide product version"})
		}
	}
	return out
}

func builtinRules() []rule {
	return []rule{
		{header: "Server", pattern: regexp.MustCompile(`(?i)nginx/1\.(1[5-7]|18)\.[0-9]+`), id: "NGINX-OLD", severity: "medium", summary: "Outdated nginx version detected", mitig: "Upgrade nginx to >=1.24 LTS"},
		{header: "X-Powered-By", pattern: regexp.MustCompile(`(?i)PHP/(5\.|7\.[0-3])`), id: "PHP-EOL", severity: "high", summary: "End-of-life PHP version exposed", mitig: "Upgrade to PHP 8.x"},
		{header: "X-Powered-By", pattern: regexp.MustCompile(`(?i)Express`), id: "EXPRESS-DISCLOSURE", severity: "info", summary: "Express version disclosed via X-Powered-By", mitig: "Set app.disable('x-powered-by')"},
		{tech: "wordpress", pattern: regexp.MustCompile(`/wp-login\.php`), id: "WP-LOGIN-EXPOSED", severity: "info", summary: "WordPress wp-login.php is publicly reachable", mitig: "Restrict by IP / 2FA / move to /admin"},
		{tech: "phpmyadmin", id: "PHPMYADMIN-EXPOSED", severity: "high", summary: "phpMyAdmin admin interface is exposed to the internet", mitig: "Block public access and require VPN/SSH tunnel"},
		{tech: "grafana", pattern: regexp.MustCompile(`(?i)grafana`), id: "GRAFANA-ENUM", severity: "info", summary: "Grafana login page reachable; check CVE-2022-31097/31107", mitig: "Confirm version, patch, restrict access"},
		{tech: "jenkins", id: "JENKINS-EXPOSED", severity: "high", summary: "Jenkins instance reachable on public internet", mitig: "Restrict via network ACL or VPN"},
	}
}

func joinHeaders(h map[string]string) string {
	parts := []string{}
	for k, v := range h {
		parts = append(parts, k+":"+v)
	}
	return strings.Join(parts, " ")
}

func contains(arr []string, s string) bool {
	for _, a := range arr {
		if a == s {
			return true
		}
	}
	return false
}
