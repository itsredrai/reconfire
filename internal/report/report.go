package report

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/cve"
	"github.com/itsredrai/reconfire/internal/ports"
)

type Run struct {
	Target     string
	StartedAt  time.Time
	Subdomains []string
	Probes     []crawl.Probe
	Ports      []ports.HostScan
	CVEs       []cve.Finding
	Lines      []string
	mu         sync.Mutex
}

func NewRun(target string) *Run {
	return &Run{Target: target, StartedAt: time.Now()}
}

func (r *Run) Log(format string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := fmt.Sprintf("%s %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	r.Lines = append(r.Lines, line)
	fmt.Fprintln(os.Stderr, line)
}

func Write(r *Run, path string) error {
	if path == "" {
		return nil
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	fmt.Fprintf(f, "# Reconfire report — %s\n\n", r.Target)
	fmt.Fprintf(f, "Started: %s · duration: %s\n\n", r.StartedAt.Format(time.RFC3339), time.Since(r.StartedAt).Round(time.Second))

	fmt.Fprintln(f, "## Subdomains")
	if len(r.Subdomains) == 0 {
		fmt.Fprintln(f, "_none discovered_")
	} else {
		for _, s := range r.Subdomains {
			fmt.Fprintf(f, "- `%s`\n", s)
		}
	}
	fmt.Fprintln(f)

	fmt.Fprintln(f, "## HTTP probes")
	if len(r.Probes) == 0 {
		fmt.Fprintln(f, "_no live HTTP services_")
	} else {
		fmt.Fprintln(f, "| URL | Status | Server | Tech | Title |")
		fmt.Fprintln(f, "|---|---|---|---|---|")
		ps := append([]crawl.Probe{}, r.Probes...)
		sort.Slice(ps, func(i, j int) bool { return ps[i].URL < ps[j].URL })
		for _, p := range ps {
			fmt.Fprintf(f, "| %s | %d | %s | %s | %s |\n", p.URL, p.Status, esc(p.Server), strings.Join(p.Tech, ", "), esc(p.Title))
		}
	}
	fmt.Fprintln(f)

	fmt.Fprintln(f, "## Open ports")
	for _, h := range r.Ports {
		if len(h.Open) == 0 {
			continue
		}
		fmt.Fprintf(f, "### %s\n\n", h.Host)
		fmt.Fprintln(f, "| Port | Service | Banner |")
		fmt.Fprintln(f, "|---|---|---|")
		for _, p := range h.Open {
			fmt.Fprintf(f, "| %d | %s | %s |\n", p.Port, p.Service, esc(truncate(p.Banner, 80)))
		}
		fmt.Fprintln(f)
	}

	fmt.Fprintln(f, "## Findings")
	if len(r.CVEs) == 0 {
		fmt.Fprintln(f, "_no findings_")
	} else {
		sort.Slice(r.CVEs, func(i, j int) bool { return severityRank(r.CVEs[i].Severity) > severityRank(r.CVEs[j].Severity) })
		fmt.Fprintln(f, "| Severity | Host | ID | Summary | Mitigation |")
		fmt.Fprintln(f, "|---|---|---|---|---|")
		for _, c := range r.CVEs {
			fmt.Fprintf(f, "| %s | %s | %s | %s | %s |\n", c.Severity, c.Host, c.ID, esc(c.Summary), esc(c.Mitigation))
		}
	}
	fmt.Fprintln(f)

	fmt.Fprintln(f, "## Log")
	fmt.Fprintln(f, "```")
	for _, l := range r.Lines {
		fmt.Fprintln(f, l)
	}
	fmt.Fprintln(f, "```")
	return nil
}

func Summary(r *Run, w io.Writer) {
	open := 0
	for _, h := range r.Ports {
		open += len(h.Open)
	}
	fmt.Fprintf(w, "\nreconfire complete\n")
	fmt.Fprintf(w, "  target:      %s\n", r.Target)
	fmt.Fprintf(w, "  subdomains:  %d\n", len(r.Subdomains))
	fmt.Fprintf(w, "  http alive:  %d\n", len(r.Probes))
	fmt.Fprintf(w, "  open ports:  %d\n", open)
	fmt.Fprintf(w, "  findings:    %d\n", len(r.CVEs))
}

func esc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
