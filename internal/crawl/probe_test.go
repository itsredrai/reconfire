package crawl

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/itsredrai/reconfire/internal/fingerprint"
)

func page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx/1.18.0")
	w.Write([]byte("<html><TITLE lang=en>\n Tom &amp; Jerry | shop </TITLE><script src=/wp-content/a.js></script></html>"))
}

func TestRunReadsAPage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(page))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	got, err := Run(context.Background(), []string{host}, Options{AllowPrivate: true, Fingerprinter: fingerprint.Default()})
	if err != nil {
		t.Fatal(err)
	}
	var p *Probe
	for i := range got {
		if strings.HasPrefix(got[i].URL, "https://") {
			p = &got[i]
		}
	}
	if p == nil {
		t.Fatalf("no https probe in %+v", got)
	}
	if p.Status != 200 || p.Title != "Tom & Jerry | shop" || p.Server != "nginx/1.18.0" {
		t.Errorf("got %+v", p)
	}
	if !reflect.DeepEqual(p.Tech, []string{"nginx", "wordpress"}) {
		t.Errorf("tech %v", p.Tech)
	}
	if p.TLS != "TLS 1.3" || p.CertExpires == nil || p.CertMismatch {
		t.Errorf("tls %q, expires %v, mismatch %v", p.TLS, p.CertExpires, p.CertMismatch)
	}
}

func TestRunLeavesPrivateAddressesAlone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a private address was requested")
	}))
	defer srv.Close()
	got, err := Run(context.Background(), []string{strings.TrimPrefix(srv.URL, "http://")}, Options{})
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestExtractTitle(t *testing.T) {
	cases := map[string]string{
		"<title>plain</title>": "plain",
		"no title":             "",
		"<title>never closed":  "",
		strings.Repeat("Ⱥ", 4000) + "<title>after Ⱥ</title>":        "after Ⱥ",
		"<title>" + strings.Repeat("a", maxText+50) + "</title>":    strings.Repeat("a", maxText) + "…",
		"<title>&lt;script&gt;alert(1)&lt;/script&gt;\x00x</title>": "<script>alert(1)</script> x",
	}
	for body, want := range cases {
		if got := extractTitle([]byte(body)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func site(t *testing.T, handler http.HandlerFunc, opts Options) []Probe {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	opts.AllowPrivate = true
	got, err := Run(context.Background(), []string{strings.TrimPrefix(srv.URL, "http://")}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRunFollowsRedirectsWithinTheSite(t *testing.T) {
	got := site(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Write([]byte("<title>Grafana</title>"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "1"})
		http.Redirect(w, r, "/login", http.StatusFound)
	}, Options{Fingerprinter: fingerprint.Default()})
	if len(got) != 1 || got[0].Status != 200 || got[0].RedirectsTo != "" || !strings.HasSuffix(got[0].FinalURL, "/login") {
		t.Fatalf("got %+v", got)
	}
	if !reflect.DeepEqual(got[0].Tech, []string{"grafana", "php"}) {
		t.Errorf("tech %v", got[0].Tech)
	}
}

func TestRunLeavesOtherRedirectsAlone(t *testing.T) {
	for _, location := range []string{"https://other.test/", "http://other.test/", "//other.test/", "/100%", "https://%{HTTP_HOST}/"} {
		requests := 0
		got := site(t, func(w http.ResponseWriter, _ *http.Request) {
			requests++
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusMovedPermanently)
		}, Options{})
		if len(got) != 1 || got[0].Status != 301 || got[0].RedirectsTo != location || got[0].FinalURL != "" || requests != 1 {
			t.Errorf("%s: %d requests, got %+v", location, requests, got)
		}
	}
}

func TestRunGivesUpOnRedirectLoops(t *testing.T) {
	requests := 0
	got := site(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Redirect(w, r, "/again", http.StatusFound)
	}, Options{})
	if len(got) != 1 || got[0].Status != 302 || got[0].RedirectsTo != "/again" || requests != maxRedirects+1 {
		t.Errorf("%d requests, got %+v", requests, got)
	}
}

func TestRunDoesNotWaitForSwitchedProtocols(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	got := site(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		go func() {
			<-release
			conn.Close()
		}()
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
	}, Options{Timeout: time.Second})
	if len(got) != 1 || got[0].Status != 101 || time.Since(start) > 10*time.Second {
		t.Errorf("after %s: %+v", time.Since(start), got)
	}
}

func TestRunDropsEndlessHeaders(t *testing.T) {
	got := site(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Long", strings.Repeat("a", 2*maxHeaders))
	}, Options{})
	if len(got) != 0 {
		t.Errorf("%d probes", len(got))
	}
}

func TestRunReachesOldTLS(t *testing.T) {
	cases := map[string]*tls.Config{
		"TLS 1.0": {MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}},
		"TLS 1.1": {MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11, CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}},
		"TLS 1.2": {MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}},
	}
	for want, config := range cases {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(page))
		srv.TLS = config
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		got, err := Run(context.Background(), []string{strings.TrimPrefix(srv.URL, "https://")}, Options{AllowPrivate: true})
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(got, func(p Probe) bool { return p.TLS == want }) {
			t.Errorf("%s: got %+v", want, got)
		}
	}
}

func TestExpiryFitsJSON(t *testing.T) {
	odd := expiry(time.Date(2030, 12, 31, 23, 59, 59, 0, time.FixedZone("", 24*60*60)))
	if _, err := json.Marshal(odd); err != nil || odd == nil || odd.Day() != 30 {
		t.Errorf("got %v, %v", odd, err)
	}
	if late := expiry(time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -60*60))); late != nil {
		t.Errorf("got %v", late)
	}
}
