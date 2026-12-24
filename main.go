package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/itsredrai/reconfire/internal/crawl"
	"github.com/itsredrai/reconfire/internal/cve"
	"github.com/itsredrai/reconfire/internal/fingerprint"
	"github.com/itsredrai/reconfire/internal/ports"
	"github.com/itsredrai/reconfire/internal/report"
	"github.com/itsredrai/reconfire/internal/scope"
	"github.com/itsredrai/reconfire/internal/subdomains"
)

type flags struct {
	target     string
	out        string
	concurrent int
	timeout    time.Duration
	ports      string
	skipPorts  bool
	skipProbe  bool
	skipCVE    bool
	verbose    bool
}

func main() {
	f := parseFlags()
	if f.target == "" {
		fmt.Fprintln(os.Stderr, "usage: reconfire -t <domain> [-o report.md]")
		os.Exit(2)
	}

	target, err := scope.Normalize(f.target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reconfire:", err)
		os.Exit(2)
	}
	f.target = target

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	run := report.NewRun(f.target)
	run.Log("reconfire started against %s", f.target)

	found := stage(run, "subdomain enumeration", func() (subdomains.Result, error) {
		return subdomains.Enumerate(ctx, f.target, subdomains.Options{Timeout: max(f.timeout, 30*time.Second)})
	})
	for _, s := range found.Sources {
		if s.Err != nil {
			run.Log("  %s failed: %v", s.Name, s.Err)
		}
	}
	subs := found.Hosts
	run.Subdomains = subs
	run.Log("found %d unique hostnames", len(subs))

	hosts := append([]string{f.target}, subs...)

	if !f.skipProbe {
		probes := stage(run, "http probing & tech fingerprint", func() ([]crawl.Probe, error) {
			return crawl.Run(ctx, hosts, crawl.Options{
				Concurrent:    f.concurrent,
				Timeout:       f.timeout,
				Fingerprinter: fingerprint.Default(),
			})
		})
		run.Probes = probes
		alive := 0
		for _, p := range probes {
			if p.Status > 0 {
				alive++
			}
		}
		run.Log("alive: %d/%d", alive, len(hosts))
	}

	if !f.skipPorts {
		topPorts := ports.Top100()
		if f.ports != "" {
			if topPorts, err = ports.ParseList(f.ports); err != nil {
				fmt.Fprintln(os.Stderr, "reconfire:", err)
				os.Exit(2)
			}
		}
		findings := stage(run, "port scan", func() ([]ports.HostScan, error) {
			return ports.ScanMany(ctx, hosts, topPorts, ports.Options{
				Concurrent: f.concurrent * 4,
				Timeout:    1500 * time.Millisecond,
			})
		})
		run.Ports = findings
		open := 0
		for _, h := range findings {
			open += len(h.Open)
		}
		run.Log("open ports: %d", open)
	}

	if !f.skipCVE {
		run.Log("matching findings against CVE database")
		matches := cve.Match(run.Probes)
		run.CVEs = matches
		run.Log("flagged %d potential CVEs", len(matches))
	}

	if err := report.Write(run, f.out); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
	run.Log("report written: %s", f.out)
	report.Summary(run, os.Stdout)
}

func stage[T any](r *report.Run, name string, fn func() (T, error)) T {
	start := time.Now()
	r.Log("→ %s", name)
	v, err := fn()
	if err != nil {
		r.Log("✗ %s: %v", name, err)
		return v
	}
	r.Log("✓ %s (%s)", name, time.Since(start).Round(time.Millisecond))
	return v
}

func parseFlags() flags {
	var f flags
	flag.StringVar(&f.target, "t", "", "target apex domain (example.com)")
	flag.StringVar(&f.out, "o", "report.md", "output markdown report path")
	flag.IntVar(&f.concurrent, "c", 24, "concurrency level for HTTP/DNS work")
	flag.DurationVar(&f.timeout, "timeout", 8*time.Second, "per-request timeout")
	flag.StringVar(&f.ports, "ports", "", "comma-separated port list (default: top 100)")
	flag.BoolVar(&f.skipPorts, "no-ports", false, "skip port scanning")
	flag.BoolVar(&f.skipProbe, "no-probe", false, "skip HTTP probing")
	flag.BoolVar(&f.skipCVE, "no-cve", false, "skip CVE matching")
	flag.BoolVar(&f.verbose, "v", false, "verbose logging")
	flag.Parse()
	f.target = strings.TrimSpace(strings.ToLower(f.target))
	return f
}
