package subdomains

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/scope"
	"github.com/itsredrai/reconfire/internal/text"
)

const (
	attempts     = 2
	maxRedirects = 3
	maxBody      = 64 << 20
	maxHeaders   = 1 << 20
)

var ErrNoSource = errors.New("every source failed")

type Options struct {
	Timeout   time.Duration
	RetryWait time.Duration
	UserAgent string
	Sources   []Source
}

type Source struct {
	Name  string
	URL   string
	Parse func(r io.Reader, add func(string)) error
}

type SourceResult struct {
	Name  string
	Found int
	Err   error
}

type Result struct {
	Hosts   []string
	Sources []SourceResult
}

func DefaultSources() []Source {
	return []Source{
		{Name: "crt.sh", URL: "https://crt.sh/?q=%%25.%s&output=json", Parse: parseCrtSh},
		{Name: "hackertarget", URL: "https://api.hackertarget.com/hostsearch/?q=%s", Parse: parseHackertarget},
		{Name: "wayback", URL: "https://web.archive.org/cdx/search/cdx?url=*.%s&output=json&fl=original&collapse=urlkey&limit=50000", Parse: parseWayback},
	}
}

func Enumerate(ctx context.Context, target string, opts Options) (Result, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.RetryWait <= 0 {
		opts.RetryWait = 2 * time.Second
	}
	if opts.Sources == nil {
		opts.Sources = DefaultSources()
	}
	client := newClient(opts.Timeout)

	found := make([]map[string]struct{}, len(opts.Sources))
	result := Result{Sources: make([]SourceResult, len(opts.Sources))}
	var wg sync.WaitGroup
	for i, src := range opts.Sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			own := map[string]struct{}{}
			err := query(ctx, client, src, target, opts, func(raw string) {
				if host, ok := scope.Clean(raw, target); ok {
					own[host] = struct{}{}
				}
			})
			found[i] = own
			result.Sources[i] = SourceResult{Name: src.Name, Found: len(own), Err: err}
		}()
	}
	wg.Wait()

	all := map[string]struct{}{}
	for _, own := range found {
		maps.Copy(all, own)
	}
	result.Hosts = append([]string{}, slices.Sorted(maps.Keys(all))...)

	failed := func(s SourceResult) bool { return s.Err != nil }
	if len(all) == 0 && !slices.ContainsFunc(result.Sources, func(s SourceResult) bool { return !failed(s) }) {
		return result, ErrNoSource
	}
	return result, nil
}

func newClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = scope.Dialer(timeout, true)
	transport.TLSHandshakeTimeout = timeout
	transport.MaxResponseHeaderBytes = maxHeaders
	transport.DisableKeepAlives = true
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			first := via[0].URL
			if len(via) > maxRedirects || req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func query(ctx context.Context, client *http.Client, src Source, target string, opts Options, add func(string)) error {
	var err error
	for attempt := range attempts {
		if attempt > 0 {
			select {
			case <-time.After(opts.RetryWait):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		var retry bool
		retry, err = fetch(ctx, client, src, target, opts.UserAgent, add)
		if err == nil || !retry {
			break
		}
	}
	return err
}

func fetch(ctx context.Context, client *http.Client, src Source, target, agent string, add func(string)) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(src.URL, url.QueryEscape(target)), nil)
	if err != nil {
		return false, err
	}
	if agent != "" {
		req.Header.Set("User-Agent", agent)
	}
	res, err := client.Do(req)
	if err != nil {
		var failed *url.Error
		if errors.As(err, &failed) {
			if failed.Timeout() {
				return false, fmt.Errorf("no answer in %s", client.Timeout)
			}
			err = failed.Err
		}
		return true, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode >= 500, fmt.Errorf("status %d %s", res.StatusCode, http.StatusText(res.StatusCode))
	}
	return false, src.Parse(io.LimitReader(res.Body, maxBody), add)
}

func parseCrtSh(r io.Reader, add func(string)) error {
	type entry struct {
		CommonName string `json:"common_name"`
		NameValue  string `json:"name_value"`
	}
	return decodeArray(r, func(e entry) {
		add(e.CommonName)
		for rest, more := e.NameValue, true; more; {
			var name string
			name, rest, more = strings.Cut(rest, "\n")
			add(name)
		}
	})
}

func parseHackertarget(r io.Reader, add func(string)) error {
	var message string
	found := false
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		host, _, ok := strings.Cut(lines.Text(), ",")
		if ok {
			add(host)
			found = true
		} else if message == "" {
			message = text.Truncate(text.Clean(host), 80)
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if !found && message != "" {
		return errors.New(message)
	}
	return nil
}

func parseWayback(r io.Reader, add func(string)) error {
	return decodeArray(r, func(row []string) {
		if len(row) > 0 {
			add(hostOf(row[0]))
		}
	})
}

func hostOf(address string) string {
	_, rest, ok := strings.Cut(address, "://")
	if !ok {
		return ""
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	host, _, _ := strings.Cut(rest[strings.LastIndex(rest, "@")+1:], ":")
	return host
}

func decodeArray[T any](r io.Reader, each func(T)) error {
	dec := json.NewDecoder(r)
	if _, err := dec.Token(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	for dec.More() {
		var item T
		if err := dec.Decode(&item); err != nil {
			return err
		}
		each(item)
	}
	_, err := dec.Token()
	return err
}
