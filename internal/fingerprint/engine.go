package fingerprint

import (
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

type signature struct {
	name    string
	header  string
	contain string
	cookie  string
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
	for _, s := range e.sigs {
		if s.matches(h, body, title) {
			hits[s.name] = struct{}{}
		}
	}
	if len(hits) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(hits))
}

func (s signature) matches(h http.Header, body []byte, title string) bool {
	switch {
	case s.header != "":
		values := h.Values(s.header)
		return len(values) > 0 && strings.Contains(strings.ToLower(strings.Join(values, "\n")), s.contain)
	case s.cookie != "":
		return slices.ContainsFunc(h.Values("Set-Cookie"), func(v string) bool {
			name, _, _ := strings.Cut(v, "=")
			return strings.EqualFold(strings.TrimSpace(name), s.cookie)
		})
	case s.body != nil:
		return s.body.Match(body)
	case s.title != nil:
		return s.title.MatchString(title)
	}
	return false
}

func builtinSignatures() []signature {
	return []signature{
		{name: "nginx", header: "Server", contain: "nginx"},
		{name: "openresty", header: "Server", contain: "openresty"},
		{name: "apache", header: "Server", contain: "apache"},
		{name: "caddy", header: "Server", contain: "caddy"},
		{name: "litespeed", header: "Server", contain: "litespeed"},
		{name: "iis", header: "Server", contain: "microsoft-iis"},
		{name: "envoy", header: "Server", contain: "envoy"},
		{name: "traefik", header: "Server", contain: "traefik"},
		{name: "gunicorn", header: "Server", contain: "gunicorn"},
		{name: "uvicorn", header: "Server", contain: "uvicorn"},
		{name: "werkzeug", header: "Server", contain: "werkzeug"},
		{name: "cloudflare", header: "Server", contain: "cloudflare"},
		{name: "vercel", header: "Server", contain: "vercel"},
		{name: "netlify", header: "Server", contain: "netlify"},
		{name: "cloudfront", header: "X-Amz-Cf-Id"},
		{name: "fastly", header: "X-Served-By", contain: "cache-"},
		{name: "php", header: "X-Powered-By", contain: "php"},
		{name: "php", cookie: "PHPSESSID"},
		{name: "express", header: "X-Powered-By", contain: "express"},
		{name: "asp.net", header: "X-Powered-By", contain: "asp.net"},
		{name: "asp.net", header: "X-Aspnet-Version"},
		{name: "asp.net", cookie: "ASP.NET_SessionId"},
		{name: "java", cookie: "JSESSIONID"},
		{name: "next.js", header: "X-Powered-By", contain: "next.js"},
		{name: "next.js", body: regexp.MustCompile(`__NEXT_DATA__|/_next/static/`)},
		{name: "nuxt", body: regexp.MustCompile(`__NUXT__|/_nuxt/`)},
		{name: "react", body: regexp.MustCompile(`data-reactroot|__NEXT_DATA__|/_next/static/`)},
		{name: "vue", body: regexp.MustCompile(`data-v-app|/dist/vue|__NUXT__`)},
		{name: "angular", body: regexp.MustCompile(`ng-version=|<app-root`)},
		{name: "svelte", body: regexp.MustCompile(`__sveltekit|data-sveltekit`)},
		{name: "astro", body: regexp.MustCompile(`<astro-island|content="Astro v`)},
		{name: "jquery", body: regexp.MustCompile(`(?i)jquery[.-]\d|/jquery(\.min)?\.js|/jquery/`)},
		{name: "bootstrap", body: regexp.MustCompile(`(?i)/bootstrap[./@]|bootstrap(\.min)?\.(css|js)`)},
		{name: "tailwindcss", body: regexp.MustCompile(`(?i)tailwind(css)?(\.min)?\.(css|js)|cdn\.tailwindcss\.com|--tw-`)},
		{name: "wordpress", body: regexp.MustCompile(`(?i)/wp-(content|includes)/|content="WordPress`)},
		{name: "drupal", header: "X-Generator", contain: "drupal"},
		{name: "drupal", body: regexp.MustCompile(`(?i)content="Drupal`)},
		{name: "joomla", body: regexp.MustCompile(`(?i)content="Joomla`)},
		{name: "ghost", body: regexp.MustCompile(`(?i)content="Ghost `)},
		{name: "hugo", body: regexp.MustCompile(`(?i)content="Hugo `)},
		{name: "shopify", body: regexp.MustCompile(`(?i)cdn\.shopify\.com`)},
		{name: "wix", body: regexp.MustCompile(`(?i)static\.(wixstatic|parastorage)\.com`)},
		{name: "magento", body: regexp.MustCompile(`(?i)data-mage-init|text/x-magento-init`)},
		{name: "supabase", body: regexp.MustCompile(`(?i)\.supabase\.co`)},
		{name: "django", cookie: "csrftoken"},
		{name: "django", body: regexp.MustCompile(`csrfmiddlewaretoken`)},
		{name: "laravel", cookie: "laravel_session"},
		{name: "rails", body: regexp.MustCompile(`name="csrf-param"|name="authenticity_token"`)},
		{name: "kubernetes", header: "X-Kubernetes-Pf-Flowschema-Uid"},
		{name: "jenkins", header: "X-Jenkins"},
		{name: "gitlab", cookie: "_gitlab_session"},
		{name: "kibana", header: "Kbn-Name"},
		{name: "grafana", title: regexp.MustCompile(`(?i)^grafana$`)},
		{name: "prometheus", title: regexp.MustCompile(`(?i)^prometheus\b`)},
		{name: "phpmyadmin", title: regexp.MustCompile(`(?i)phpmyadmin`)},
	}
}
