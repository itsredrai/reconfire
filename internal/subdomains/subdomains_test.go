package subdomains

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL + "/?q=%s"
}

func TestEnumerateMergesSources(t *testing.T) {
	crt := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("q"); got != "example.com" {
			t.Errorf("queried %q", got)
		}
		if got := r.UserAgent(); got != "test/1" {
			t.Errorf("user agent %q", got)
		}
		fmt.Fprint(w, `[{"common_name":"example.com","name_value":"*.example.com\nwww.example.com\nadmin@example.com"},{"common_name":"api.example.com","name_value":"API.example.com\nother.test"}]`)
	})
	hacker := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "mail.example.com,192.0.2.1\nwww.example.com,192.0.2.2\n")
	})
	wayback := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[["original"],["http://old.example.com:80/a?b=c"],["https://user@shop.example.com/"],["http://sale.example.com/100%"],["::bad::"]]`)
	})
	got, err := Enumerate(context.Background(), "example.com", Options{UserAgent: "test/1", Sources: []Source{
		{Name: "crt", URL: crt, Parse: parseCrtSh},
		{Name: "hacker", URL: hacker, Parse: parseHackertarget},
		{Name: "wayback", URL: wayback, Parse: parseWayback},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "mail.example.com", "old.example.com", "sale.example.com", "shop.example.com", "www.example.com"}
	if !reflect.DeepEqual(got.Hosts, want) {
		t.Errorf("hosts %v, want %v", got.Hosts, want)
	}
	for i, n := range []int{2, 2, 3} {
		if s := got.Sources[i]; s.Found != n || s.Err != nil {
			t.Errorf("%s: %d hosts, %v; want %d", s.Name, s.Found, s.Err, n)
		}
	}
}

func TestLongReplyIsReadToTheEnd(t *testing.T) {
	const n = 5000
	src := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		for i := range n {
			fmt.Fprintf(w, "host-%d.example.com,192.0.2.1\n", i)
			if i%500 == 0 {
				w.(http.Flusher).Flush()
			}
		}
	})
	got, err := Enumerate(context.Background(), "example.com", Options{Sources: []Source{{Name: "h", URL: src, Parse: parseHackertarget}}})
	if err != nil || len(got.Hosts) != n {
		t.Fatalf("%d hosts, %v; want %d", len(got.Hosts), err, n)
	}
}

func TestOneFailedSourceIsReportedAndTheRestIsKept(t *testing.T) {
	down := serve(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	limit := serve(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "API count exceeded - Increase Quota") })
	cut := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"name_value":"kept.example.com"},{"name_va`)
	})
	got, err := Enumerate(context.Background(), "example.com", Options{Sources: []Source{
		{Name: "down", URL: down, Parse: parseCrtSh},
		{Name: "limit", URL: limit, Parse: parseHackertarget},
		{Name: "cut", URL: cut, Parse: parseCrtSh},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Hosts, []string{"kept.example.com"}) {
		t.Errorf("hosts %v", got.Hosts)
	}
	for i, want := range []string{"403", "API count exceeded", "unexpected EOF"} {
		if e := got.Sources[i].Err; e == nil || !strings.Contains(e.Error(), want) {
			t.Errorf("%s: %v, want %q", got.Sources[i].Name, e, want)
		}
	}
}

func TestServerErrorIsRetriedOnce(t *testing.T) {
	var calls atomic.Int32
	src := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `[{"name_value":"www.example.com"}]`)
	})
	got, err := Enumerate(context.Background(), "example.com", Options{RetryWait: time.Millisecond, Sources: []Source{{Name: "s", URL: src, Parse: parseCrtSh}}})
	if err != nil || len(got.Hosts) != 1 || calls.Load() != 2 {
		t.Fatalf("hosts %v, %v, %d calls", got.Hosts, err, calls.Load())
	}
}

func TestSlowSourceIsNotAskedTwice(t *testing.T) {
	var calls atomic.Int32
	src := serve(t, func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-r.Context().Done()
	})
	got, err := Enumerate(context.Background(), "example.com", Options{Timeout: 300 * time.Millisecond, RetryWait: time.Millisecond, Sources: []Source{{Name: "s", URL: src, Parse: parseCrtSh}}})
	if err == nil || calls.Load() > 1 || !strings.Contains(got.Sources[0].Err.Error(), "no answer in 300ms") {
		t.Fatalf("%v, %d calls", err, calls.Load())
	}
}

func TestSourceCannotSendUsElsewhere(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a redirect to another host was followed")
	}))
	defer other.Close()
	src := serve(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/reboot", http.StatusFound)
	})
	got, err := Enumerate(context.Background(), "example.com", Options{Sources: []Source{{Name: "s", URL: src, Parse: parseCrtSh}}})
	if !errors.Is(err, ErrNoSource) || !strings.Contains(got.Sources[0].Err.Error(), "302") {
		t.Fatalf("%v, %v", err, got.Sources[0].Err)
	}
}

func TestEverySourceFailedIsAnError(t *testing.T) {
	down := serve(t, func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusNotFound) })
	if _, err := Enumerate(context.Background(), "example.com", Options{Sources: []Source{{Name: "s", URL: down, Parse: parseCrtSh}}}); !errors.Is(err, ErrNoSource) {
		t.Fatalf("got %v", err)
	}
}

func TestDefaultSourcesFormat(t *testing.T) {
	for _, s := range DefaultSources() {
		got := fmt.Sprintf(s.URL, "example.com")
		if strings.Contains(got, "%!") || !strings.Contains(got, "example.com") {
			t.Errorf("%s: %s", s.Name, got)
		}
	}
}
