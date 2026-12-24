package crawl

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/fingerprint"
)

type Probe struct {
	URL       string
	Host      string
	Status    int
	Title     string
	Server    string
	TLS       string
	BodyHash  string
	Length    int
	Latency   time.Duration
	Headers   map[string]string
	Tech      []string
	RedirTo   string
	Cert      string
	Reachable bool
}

type Options struct {
	Concurrent    int
	Timeout       time.Duration
	Fingerprinter *fingerprint.Engine
}

func Run(ctx context.Context, hosts []string, opts Options) ([]Probe, error) {
	if opts.Concurrent <= 0 {
		opts.Concurrent = 16
	}
	if opts.Timeout == 0 {
		opts.Timeout = 8 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 32,
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	out := make([]Probe, 0, len(hosts)*2)
	mu := sync.Mutex{}
	sem := make(chan struct{}, opts.Concurrent)
	var wg sync.WaitGroup

	for _, h := range hosts {
		h := strings.TrimSpace(h)
		if h == "" {
			continue
		}
		for _, scheme := range []string{"https", "http"} {
			scheme := scheme
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				p := fetch(ctx, client, scheme, h, opts.Fingerprinter)
				if p.Reachable {
					mu.Lock()
					out = append(out, p)
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	return out, nil
}

func fetch(ctx context.Context, client *http.Client, scheme, host string, fp *fingerprint.Engine) Probe {
	url := fmt.Sprintf("%s://%s", scheme, host)
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Probe{URL: url, Host: host}
	}
	req.Header.Set("User-Agent", "reconfire/0.1 (+recon scanner)")
	req.Header.Set("Accept", "text/html,*/*;q=0.8")

	res, err := client.Do(req)
	if err != nil {
		return Probe{URL: url, Host: host}
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(res.Body, 512*1024))
	p := Probe{
		URL:       url,
		Host:      host,
		Status:    res.StatusCode,
		Server:    res.Header.Get("Server"),
		Length:    len(body),
		Latency:   time.Since(start),
		Headers:   flattenHeaders(res.Header),
		Title:     extractTitle(string(body)),
		Reachable: true,
	}
	if loc := res.Header.Get("Location"); loc != "" {
		p.RedirTo = loc
	}
	if res.TLS != nil {
		p.TLS = res.TLS.NegotiatedProtocol
		if len(res.TLS.PeerCertificates) > 0 {
			p.Cert = res.TLS.PeerCertificates[0].Subject.CommonName
		}
	}
	if fp != nil {
		p.Tech = fp.Detect(res.Header, body, p.Title)
	}
	return p
}

func flattenHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = strings.Join(v, ", ")
	}
	return out
}

func extractTitle(body string) string {
	lo := strings.ToLower(body)
	a := strings.Index(lo, "<title")
	if a < 0 {
		return ""
	}
	c := strings.Index(lo[a:], ">")
	if c < 0 {
		return ""
	}
	rest := body[a+c+1:]
	loRest := strings.ToLower(rest)
	end := strings.Index(loRest, "</title>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}
