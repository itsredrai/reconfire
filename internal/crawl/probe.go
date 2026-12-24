package crawl

import (
	"cmp"
	"context"
	"crypto/tls"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/fingerprint"
	"github.com/itsredrai/reconfire/internal/pool"
	"github.com/itsredrai/reconfire/internal/scope"
	"github.com/itsredrai/reconfire/internal/text"
)

const (
	maxBody      = 512 << 10
	maxHeaders   = 64 << 10
	maxText      = 200
	maxRedirects = 3
)

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type Probe struct {
	URL          string            `json:"url"`
	FinalURL     string            `json:"final_url,omitempty"`
	Host         string            `json:"host"`
	Status       int               `json:"status"`
	Title        string            `json:"title,omitempty"`
	Server       string            `json:"server,omitempty"`
	RedirectsTo  string            `json:"redirects_to,omitempty"`
	Tech         []string          `json:"tech"`
	TLS          string            `json:"tls,omitempty"`
	Cert         string            `json:"certificate,omitempty"`
	CertExpires  *time.Time        `json:"certificate_expires,omitempty"`
	CertMismatch bool              `json:"certificate_mismatch,omitempty"`
	Length       int               `json:"length"`
	LatencyMS    int64             `json:"latency_ms"`
	Headers      map[string]string `json:"headers"`
}

type Options struct {
	Concurrent    int
	Timeout       time.Duration
	UserAgent     string
	AllowPrivate  bool
	Fingerprinter *fingerprint.Engine
}

func Run(ctx context.Context, hosts []string, opts Options) ([]Probe, error) {
	if opts.Concurrent <= 0 {
		opts.Concurrent = 16
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	transport := newTransport(opts)

	schemes := []string{"https", "http"}
	out := make([]Probe, 0, len(hosts))
	var mu sync.Mutex
	pool.Each(ctx, opts.Concurrent, len(hosts)*len(schemes), func(i int) {
		p, err := fetch(ctx, transport, schemes[i%len(schemes)], hosts[i/len(schemes)], opts)
		if err != nil {
			return
		}
		mu.Lock()
		out = append(out, p)
		mu.Unlock()
	})
	slices.SortFunc(out, func(a, b Probe) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(b.URL, a.URL))
	})
	return out, ctx.Err()
}

func newTransport(opts Options) *http.Transport {
	var suites []uint16
	for _, suite := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		suites = append(suites, suite.ID)
	}
	dial := scope.Dialer(opts.Timeout, opts.AllowPrivate)
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dial(ctx, network, scope.Absolute(address))
		},
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: suites},
		TLSHandshakeTimeout:    opts.Timeout,
		MaxResponseHeaderBytes: maxHeaders,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
	}
}

func fetch(ctx context.Context, transport http.RoundTripper, scheme, host string, opts Options) (Probe, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	at := &url.URL{Scheme: scheme, Host: host}
	p := Probe{URL: at.String(), Host: host, Tech: []string{}}
	start := time.Now()
	for hop := 0; ; hop++ {
		res, body, err := get(ctx, transport, at, opts.UserAgent)
		if err != nil && hop == 0 {
			return Probe{}, err
		}
		if err != nil {
			break
		}
		if hop == 0 {
			p.LatencyMS = time.Since(start).Milliseconds()
		} else {
			p.FinalURL = at.String()
		}
		p.read(at, res, body)
		if opts.Fingerprinter != nil {
			p.Tech = append(p.Tech, opts.Fingerprinter.Detect(res.Header, body, p.Title)...)
		}
		location, next := redirect(at, res)
		p.RedirectsTo = short(location)
		if next == nil || hop == maxRedirects {
			break
		}
		at = next
	}
	slices.Sort(p.Tech)
	p.Tech = slices.Compact(p.Tech)
	return p, nil
}

func get(ctx context.Context, transport http.RoundTripper, at *url.URL, agent string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	if agent != "" {
		req.Header.Set("User-Agent", agent)
	}
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, maxBody))
	return res, body, nil
}

func (p *Probe) read(at *url.URL, res *http.Response, body []byte) {
	p.Status = res.StatusCode
	p.Title = extractTitle(body)
	p.Server = short(res.Header.Get("Server"))
	p.Length = len(body)
	p.Headers = flattenHeaders(res.Header)
	if res.TLS == nil {
		return
	}
	p.TLS = tls.VersionName(res.TLS.Version)
	if len(res.TLS.PeerCertificates) == 0 {
		return
	}
	leaf := res.TLS.PeerCertificates[0]
	p.Cert = short(leaf.Subject.CommonName)
	p.CertExpires = expiry(leaf.NotAfter)
	p.CertMismatch = leaf.VerifyHostname(at.Hostname()) != nil
}

func redirect(at *url.URL, res *http.Response) (string, *url.URL) {
	location := res.Header.Get("Location")
	if res.StatusCode < 300 || res.StatusCode > 399 || location == "" {
		return "", nil
	}
	next, err := at.Parse(location)
	if err != nil || !sameSite(at, next) {
		return location, nil
	}
	return location, next
}

func sameSite(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func expiry(t time.Time) *time.Time {
	t = t.UTC()
	if t.Year() < 0 || t.Year() > 9999 {
		return nil
	}
	return &t
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = strings.Join(v, ", ")
	}
	return out
}

func extractTitle(body []byte) string {
	m := titleTag.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return short(html.UnescapeString(string(m[1])))
}

func short(s string) string {
	return text.Truncate(text.Clean(s), maxText)
}
