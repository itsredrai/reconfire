package report

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/cve"
	"github.com/itsredrai/reconfire/internal/ports"
)

func sample() *Run {
	r := NewRun("example.com", io.Discard)
	r.FinishedAt = r.StartedAt.Add(65 * time.Second)
	r.Stages = Stages{Done, Done, Done, Done}
	r.Subdomains = []string{"www.example.com"}
	r.Probes = []crawl.Probe{
		{URL: "https://www.example.com", Host: "www.example.com", Status: 200, Title: "a|b <img src=x> [x](http://evil.test) `c`", Tech: []string{"nginx", "php"}},
		{URL: "http://www.example.com", Host: "www.example.com", Status: 301, RedirectsTo: "https://www.example.com/"},
	}
	r.Ports = []ports.HostScan{{Host: "www.example.com", Addr: "192.0.2.1", Open: []ports.Result{{Port: 22, Service: "ssh", Banner: strings.Repeat("я", 100)}}}}
	r.Findings = []cve.Finding{{Host: "www.example.com", Severity: "low", ID: "MISSING-CSP", Summary: "s", Mitigation: "m"}}
	r.Log("source failed: %s", "one\ntwo ``` three \x1b[2J\rfour")
	return r
}

func TestMarkdownEscapesWhatTheSiteSent(t *testing.T) {
	var b bytes.Buffer
	if err := sample().Markdown(&b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{
		"took 1m5s.",
		"a\\|b &lt;img src=x&gt; \\[x\\](http://evil.test) \\`c\\`",
		"| www.example.com | 192.0.2.1 | 22 | ssh | " + strings.Repeat("я", 80) + "… |",
		"| low | www.example.com | MISSING-CSP | s |  | m |",
		"- `www.example.com`",
		"one; two ''' three  [2J four",
		"| http://www.example.com | 301 | https://www.example.com/ |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "<img") || strings.ContainsAny(got, "\x1b\r") || strings.Count(got, "```") != 2 {
		t.Errorf("not escaped:\n%s", got)
	}
}

func TestStagesThatDidNotRunAreNotEmptyResults(t *testing.T) {
	r := NewRun("example.com", io.Discard)
	r.Stages = Stages{Subdomains: Failed, Probes: Interrupted, Ports: Skipped, Findings: Done}
	var b, summary bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"## Findings\n\n_none_\n",
		"## HTTP probes\n\n_interrupted, the list is not complete_\n",
		"## Open ports\n\n_skipped_\n",
		"## Subdomains\n\n_failed, see the log_\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
	r.Summary(&summary)
	for _, want := range []string{"subdomains:  failed", "http alive:  0 (interrupted)", "open ports:  skipped", "findings:    0"} {
		if !strings.Contains(summary.String(), want) {
			t.Errorf("no %q in\n%s", want, summary.String())
		}
	}
}

func TestAddressThatAnswersEverywhereIsOneRow(t *testing.T) {
	r := NewRun("example.com", io.Discard)
	r.Stages.Ports = Done
	r.Ports = []ports.HostScan{{Host: "a.test", Addr: "192.0.2.1", Note: ports.Everything, Open: []ports.Result{{Port: 21}, {Port: 22}}}}
	var b bytes.Buffer
	if err := r.Markdown(&b); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(b.String(), "| a.test |"); got != 1 {
		t.Errorf("%d rows\n%s", got, b.String())
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var b bytes.Buffer
	if err := sample().JSON(&b); err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"target", "started_at", "finished_at", "stages", "subdomains", "probes", "ports", "findings", "log"} {
		if back[key] == nil {
			t.Errorf("no %q", key)
		}
	}
}

func TestEmptyRunHasListsNotNulls(t *testing.T) {
	var b bytes.Buffer
	r := NewRun("example.com", io.Discard)
	r.Log("started")
	if err := r.JSON(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "null") {
		t.Errorf("null in %s", b.String())
	}
}

func TestCounts(t *testing.T) {
	r := sample()
	if r.Alive() != 1 || r.OpenPorts() != 1 {
		t.Errorf("alive %d, open %d", r.Alive(), r.OpenPorts())
	}
}

func TestSave(t *testing.T) {
	var out bytes.Buffer
	hello := func(w io.Writer) error { _, err := io.WriteString(w, "hello"); return err }
	if err := Save("-", &out, hello); err != nil || out.String() != "hello" {
		t.Errorf("stdout: %q, %v", out.String(), err)
	}
	path := filepath.Join(t.TempDir(), "r.md")
	if err := Save(path, &out, hello); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "hello" {
		t.Errorf("file: %q, %v", got, err)
	}
	if err := Save(filepath.Join(path, "no", "x"), &out, hello); err == nil {
		t.Error("no error for a bad path")
	}
}
