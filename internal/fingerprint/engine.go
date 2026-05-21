package fingerprint

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

type signature struct {
	name    string
	header  string
	contain string
	body    *regexp.Regexp
	title   *regexp.Regexp
}

type Engine struct {
	sigs []signature
}

func Default() *Engine {
	return &Engine{sigs: builtinSignatures()}
}

func (e *Engine) Detect(h http.Header, body []byte, title string) []string {
	hits := map[string]struct{}{}
	bodyStr := string(body)
	for _, s := range e.sigs {
		if s.header != "" {
			v := h.Get(s.header)
			if v == "" {
				continue
			}
			if s.contain == "" || strings.Contains(strings.ToLower(v), s.contain) {
				hits[s.name] = struct{}{}
			}
			continue
		}
		if s.body != nil && s.body.MatchString(bodyStr) {
			hits[s.name] = struct{}{}
		}
		if s.title != nil && s.title.MatchString(title) {
			hits[s.name] = struct{}{}
		}
	}
	out := make([]string, 0, len(hits))
	for k := range hits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func builtinSignatures() []signature {
	return []signature{
		{name: "nginx", header: "Server", contain: "nginx"},
		{name: "apache", header: "Server", contain: "apache"},
		{name: "caddy", header: "Server", contain: "caddy"},
		{name: "cloudflare", header: "Server", contain: "cloudflare"},
		{name: "envoy", header: "Server", contain: "envoy"},
		{name: "traefik", header: "Server", contain: "traefik"},
		{name: "iis", header: "Server", contain: "iis"},
		{name: "php", header: "X-Powered-By", contain: "php"},
		{name: "express", header: "X-Powered-By", contain: "express"},
		{name: "asp.net", header: "X-Powered-By", contain: "asp.net"},
		{name: "next.js", header: "X-Powered-By", contain: "next.js"},
		{name: "vercel", header: "Server", contain: "vercel"},
		{name: "wordpress", body: regexp.MustCompile(`(?i)/wp-(content|includes)/`)},
		{name: "drupal", body: regexp.MustCompile(`(?i)content="Drupal`)},
		{name: "joomla", body: regexp.MustCompile(`(?i)content="Joomla`)},
		{name: "react", body: regexp.MustCompile(`(?i)data-reactroot|__NEXT_DATA__|/_next/`)},
		{name: "vue", body: regexp.MustCompile(`(?i)data-v-app|/dist/vue|nuxt`)},
		{name: "angular", body: regexp.MustCompile(`(?i)ng-version|<app-root`)},
		{name: "jquery", body: regexp.MustCompile(`(?i)jquery[\.-]\d|/jquery/`)},
		{name: "bootstrap", body: regexp.MustCompile(`(?i)/bootstrap[\./]`)},
		{name: "tailwindcss", body: regexp.MustCompile(`(?i)tailwind`)},
		{name: "django", body: regexp.MustCompile(`(?i)csrfmiddlewaretoken`)},
		{name: "laravel", body: regexp.MustCompile(`(?i)laravel_session`)},
		{name: "rails", body: regexp.MustCompile(`(?i)csrf-param|authenticity_token`)},
		{name: "supabase", body: regexp.MustCompile(`(?i)supabase\.co`)},
		{name: "shopify", body: regexp.MustCompile(`(?i)cdn\.shopify\.com`)},
		{name: "wix", body: regexp.MustCompile(`(?i)wix\.com|wix\-`)},
		{name: "magento", body: regexp.MustCompile(`(?i)mage\-init|magento`)},
		{name: "openresty", header: "Server", contain: "openresty"},
		{name: "jenkins", header: "X-Jenkins", contain: ""},
		{name: "kubernetes", header: "X-Kubernetes-Pf", contain: ""},
		{name: "grafana", title: regexp.MustCompile(`(?i)grafana`)},
		{name: "phpmyadmin", title: regexp.MustCompile(`(?i)phpmyadmin`)},
	}
}
