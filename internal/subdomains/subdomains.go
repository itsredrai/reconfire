package subdomains

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Options struct {
	Concurrent int
	Timeout    time.Duration
}

type source func(ctx context.Context, target string, client *http.Client) ([]string, error)

func Enumerate(ctx context.Context, target string, opts Options) ([]string, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 12 * time.Second
	}
	client := &http.Client{Timeout: opts.Timeout}

	sources := []source{
		crtSh,
		hackertarget,
		wayback,
	}

	seen := map[string]struct{}{}
	results := make(chan []string, len(sources))
	for _, src := range sources {
		s := src
		go func() {
			vals, _ := s(ctx, target, client)
			results <- vals
		}()
	}
	for i := 0; i < len(sources); i++ {
		for _, h := range <-results {
			h = strings.ToLower(strings.TrimPrefix(h, "*."))
			h = strings.TrimSpace(h)
			if h == "" || h == target {
				continue
			}
			if !strings.HasSuffix(h, "."+target) && h != target {
				continue
			}
			seen[h] = struct{}{}
		}
	}

	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

func crtSh(ctx context.Context, target string, client *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", target)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "reconfire/0.1")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(res.Body).Decode(&entries); err != nil {
		return nil, err
	}
	out := []string{}
	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out, nil
}

func hackertarget(ctx context.Context, target string, client *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", target)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "reconfire/0.1")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	buf := make([]byte, 1<<20)
	n, _ := res.Body.Read(buf)
	out := []string{}
	for _, ln := range strings.Split(string(buf[:n]), "\n") {
		parts := strings.SplitN(ln, ",", 2)
		if len(parts) > 0 && parts[0] != "" {
			out = append(out, parts[0])
		}
	}
	return out, nil
}

func wayback(ctx context.Context, target string, client *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s&output=json&fl=original&collapse=urlkey", target)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "reconfire/0.1")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var rows [][]string
	if err := json.NewDecoder(res.Body).Decode(&rows); err != nil {
		return nil, err
	}
	out := []string{}
	for i, r := range rows {
		if i == 0 || len(r) == 0 {
			continue
		}
		u := r[0]
		u = strings.TrimPrefix(u, "http://")
		u = strings.TrimPrefix(u, "https://")
		host := strings.Split(u, "/")[0]
		host = strings.Split(host, ":")[0]
		out = append(out, host)
	}
	return out, nil
}
