package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/cve"
	"github.com/itsredrai/reconfire/internal/ports"
	"github.com/itsredrai/reconfire/internal/text"
)

const maxLine = 500

type State string

const (
	Done        State = "done"
	Skipped     State = "skipped"
	Failed      State = "failed"
	Interrupted State = "interrupted"
)

type Stages struct {
	Subdomains State `json:"subdomains"`
	Probes     State `json:"probes"`
	Ports      State `json:"ports"`
	Findings   State `json:"findings"`
}

type Run struct {
	Target     string           `json:"target"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt time.Time        `json:"finished_at"`
	Stages     Stages           `json:"stages"`
	Subdomains []string         `json:"subdomains"`
	Probes     []crawl.Probe    `json:"probes"`
	Ports      []ports.HostScan `json:"ports"`
	Findings   []cve.Finding    `json:"findings"`
	Lines      []string         `json:"log"`

	mu  sync.Mutex
	log io.Writer
}

func NewRun(target string, log io.Writer) *Run {
	return &Run{
		Target:     target,
		StartedAt:  time.Now(),
		Stages:     Stages{Skipped, Skipped, Skipped, Skipped},
		Subdomains: []string{},
		Probes:     []crawl.Probe{},
		Ports:      []ports.HostScan{},
		Findings:   []cve.Finding{},
		log:        log,
	}
}

func (r *Run) Log(format string, a ...any) {
	line := strings.ReplaceAll(fmt.Sprintf(format, a...), "\n", "; ")
	line = time.Now().Format(time.TimeOnly) + " " + text.Truncate(text.Printable(line), maxLine)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Lines = append(r.Lines, line)
	fmt.Fprintln(r.log, line)
}

func (r *Run) Alive() int {
	hosts := map[string]struct{}{}
	for _, p := range r.Probes {
		hosts[p.Host] = struct{}{}
	}
	return len(hosts)
}

func (r *Run) OpenPorts() int {
	n := 0
	for _, h := range r.Ports {
		n += len(h.Open)
	}
	return n
}

func Save(path string, stdout io.Writer, render func(io.Writer) error) error {
	var buf bytes.Buffer
	if err := render(&buf); err != nil {
		return err
	}
	if path == "-" {
		_, err := stdout.Write(buf.Bytes())
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func (r *Run) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func (r *Run) Markdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Reconfire report: %s\n\n", r.Target)
	fmt.Fprintf(&b, "Started %s, took %s.\n\n", r.StartedAt.Format(time.RFC3339), r.FinishedAt.Sub(r.StartedAt).Round(time.Second))

	b.WriteString("## Findings\n\n" + r.Stages.Findings.note(len(r.Findings), "none"))
	if len(r.Findings) > 0 {
		table(&b, "Severity", "Host", "ID", "Summary", "Evidence", "Mitigation")
		for _, f := range r.Findings {
			row(&b, f.Severity, f.Host, f.ID, f.Summary, f.Evidence, f.Mitigation)
		}
	}

	b.WriteString("\n## HTTP probes\n\n" + r.Stages.Probes.note(len(r.Probes), "no live HTTP services"))
	if len(r.Probes) > 0 {
		table(&b, "URL", "Status", "Leads to", "Server", "TLS", "Tech", "Title")
		for _, p := range r.Probes {
			row(&b, p.URL, fmt.Sprint(p.Status), cmp.Or(p.RedirectsTo, p.FinalURL), p.Server, p.TLS, strings.Join(p.Tech, ", "), p.Title)
		}
	}

	b.WriteString("\n## Open ports\n\n" + r.Stages.Ports.note(r.OpenPorts(), "none"))
	if r.OpenPorts() > 0 {
		table(&b, "Host", "Address", "Port", "Service", "Banner")
		for _, h := range r.Ports {
			if h.Note != "" && len(h.Open) > 0 {
				row(&b, h.Host, h.Addr, "", "", h.Note)
				continue
			}
			for _, p := range h.Open {
				row(&b, h.Host, h.Addr, fmt.Sprint(p.Port), p.Service, text.Truncate(p.Banner, 80))
			}
		}
	}

	b.WriteString("\n## Subdomains\n\n" + r.Stages.Subdomains.note(len(r.Subdomains), "none discovered"))
	for _, s := range r.Subdomains {
		fmt.Fprintf(&b, "- `%s`\n", s)
	}

	b.WriteString("\n## Log\n\n```\n")
	for _, l := range r.Lines {
		b.WriteString(strings.ReplaceAll(l, "```", "'''") + "\n")
	}
	b.WriteString("```\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func (r *Run) Summary(w io.Writer) {
	fmt.Fprintf(w, "\n  target:      %s\n", r.Target)
	fmt.Fprintf(w, "  subdomains:  %s\n", r.Stages.Subdomains.count(len(r.Subdomains)))
	fmt.Fprintf(w, "  http alive:  %s\n", r.Stages.Probes.count(r.Alive()))
	fmt.Fprintf(w, "  open ports:  %s\n", r.Stages.Ports.count(r.OpenPorts()))
	fmt.Fprintf(w, "  findings:    %s\n", r.Stages.Findings.count(len(r.Findings)))
}

func (s State) note(found int, none string) string {
	switch {
	case s == Skipped:
		return "_skipped_\n"
	case s == Failed:
		return "_failed, see the log_\n"
	case s == Interrupted:
		return "_interrupted, the list is not complete_\n\n"
	case found == 0:
		return "_" + none + "_\n"
	}
	return ""
}

func (s State) count(found int) string {
	switch s {
	case Done:
		return strconv.Itoa(found)
	case Interrupted:
		return fmt.Sprintf("%d (interrupted)", found)
	}
	return string(s)
}

func table(b *strings.Builder, columns ...string) {
	fmt.Fprintf(b, "| %s |\n|%s\n", strings.Join(columns, " | "), strings.Repeat("---|", len(columns)))
}

func row(b *strings.Builder, cells ...string) {
	for i, c := range cells {
		cells[i] = escape(c)
	}
	fmt.Fprintf(b, "| %s |\n", strings.Join(cells, " | "))
}

var markdown = strings.NewReplacer(
	"\\", "\\\\", "|", "\\|", "`", "\\`", "*", "\\*", "_", "\\_", "~", "\\~",
	"[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "&", "&amp;",
)

func escape(s string) string {
	return markdown.Replace(text.Clean(s))
}
