package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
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

const (
	exitError       = 1
	exitUsage       = 2
	exitInterrupted = 130

	sourceTimeout = 30 * time.Second
	portTimeout   = 1500 * time.Millisecond
	portsPerProbe = 4
)

var version string

type config struct {
	target       string
	out          string
	json         string
	concurrent   int
	timeout      time.Duration
	ports        []int
	skipPorts    bool
	skipProbe    bool
	skipFindings bool
	allowPrivate bool
	verbose      bool
	showVersion  bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parse(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "reconfire:", err)
		return exitUsage
	}
	if cfg.showVersion {
		fmt.Fprintln(stdout, "reconfire", buildVersion())
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop)

	r := report.NewRun(cfg.target, stderr)
	scan(ctx, cfg, r)
	interrupted := ctx.Err() != nil
	if interrupted {
		r.Log("interrupted, the report is partial")
	}
	r.FinishedAt = time.Now()

	outputs := []struct {
		path   string
		render func(io.Writer) error
	}{{cfg.out, r.Markdown}, {cfg.json, r.JSON}}
	summary, code := stdout, 0
	if interrupted {
		code = exitInterrupted
	}
	for _, o := range outputs {
		if o.path == "" {
			continue
		}
		if err := report.Save(o.path, stdout, o.render); err != nil {
			fmt.Fprintln(stderr, "reconfire:", err)
			code = exitError
		}
		if o.path == "-" {
			summary = stderr
		}
	}
	r.Summary(summary)
	return code
}

func scan(ctx context.Context, cfg config, r *report.Run) {
	agent := "reconfire/" + buildVersion()

	found := stage(ctx, r, &r.Stages.Subdomains, "subdomain enumeration", func() (subdomains.Result, error) {
		return subdomains.Enumerate(ctx, cfg.target, subdomains.Options{
			Timeout:   max(cfg.timeout, sourceTimeout),
			UserAgent: agent,
		})
	})
	for _, s := range found.Sources {
		if s.Err != nil {
			r.Log("  %s failed: %v", s.Name, s.Err)
		} else if cfg.verbose {
			r.Log("  %s: %d hostnames", s.Name, s.Found)
		}
	}
	if found.Hosts != nil {
		r.Subdomains = found.Hosts
	}
	r.Log("found %d unique hostnames", len(r.Subdomains))
	hosts := append([]string{cfg.target}, r.Subdomains...)

	if !cfg.skipProbe {
		r.Probes = stage(ctx, r, &r.Stages.Probes, "http probing and tech fingerprint", func() ([]crawl.Probe, error) {
			return crawl.Run(ctx, hosts, crawl.Options{
				Concurrent:    cfg.concurrent,
				Timeout:       cfg.timeout,
				UserAgent:     agent,
				AllowPrivate:  cfg.allowPrivate,
				Fingerprinter: fingerprint.Default(),
			})
		})
		r.Log("alive: %d of %d hosts", r.Alive(), len(hosts))
	}

	if !cfg.skipPorts {
		r.Ports = stage(ctx, r, &r.Stages.Ports, "port scan", func() ([]ports.HostScan, error) {
			return ports.ScanMany(ctx, hosts, cfg.ports, ports.Options{
				Concurrent:   cfg.concurrent * portsPerProbe,
				Timeout:      portTimeout,
				AllowPrivate: cfg.allowPrivate,
			})
		})
		skipped := 0
		for _, h := range r.Ports {
			if h.Addr == "" {
				skipped++
			}
			if h.Note != "" && (h.Addr != "" || cfg.verbose) {
				r.Log("  %s: %s", h.Host, h.Note)
			}
		}
		r.Log("open ports: %d, hosts skipped: %d", r.OpenPorts(), skipped)
	}

	if !cfg.skipFindings && !(cfg.skipProbe && cfg.skipPorts) {
		r.Stages.Findings = report.Done
		if ctx.Err() != nil {
			r.Stages.Findings = report.Interrupted
		}
		r.Findings = cve.Match(r.Probes, r.Ports, time.Now())
		r.Log("findings: %d", len(r.Findings))
	}
}

func stage[T any](ctx context.Context, r *report.Run, state *report.State, name string, fn func() (T, error)) T {
	start := time.Now()
	r.Log("→ %s", name)
	v, err := fn()
	switch {
	case ctx.Err() != nil:
		*state = report.Interrupted
		r.Log("✗ %s: interrupted", name)
	case err != nil:
		*state = report.Failed
		r.Log("✗ %s: %v", name, err)
	default:
		*state = report.Done
		r.Log("✓ %s (%s)", name, time.Since(start).Round(time.Millisecond))
	}
	return v
}

func parse(args []string, stderr io.Writer) (config, error) {
	var cfg config
	var portList string
	fs := flag.NewFlagSet("reconfire", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.target, "t", "", "target apex domain (example.com)")
	fs.StringVar(&cfg.out, "o", "report.md", "Markdown report path, - for stdout, empty for none")
	fs.StringVar(&cfg.json, "json", "", "JSON report path, - for stdout")
	fs.IntVar(&cfg.concurrent, "c", 24, "concurrent HTTP probes")
	fs.DurationVar(&cfg.timeout, "timeout", 8*time.Second, "time limit for one probe with its redirects")
	fs.StringVar(&portList, "ports", "", "ports to scan, for example 22,80,8080-8090 (default: 100 common ports)")
	fs.BoolVar(&cfg.skipPorts, "no-ports", false, "skip the port scan")
	fs.BoolVar(&cfg.skipProbe, "no-probe", false, "skip HTTP probing")
	fs.BoolVar(&cfg.skipFindings, "no-cve", false, "skip finding matching")
	fs.BoolVar(&cfg.allowPrivate, "private", false, "also scan names that resolve to private addresses")
	fs.BoolVar(&cfg.verbose, "v", false, "verbose log")
	fs.BoolVar(&cfg.showVersion, "version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if cfg.showVersion {
		return cfg, nil
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if cfg.target == "" {
		return cfg, errors.New("no target, use -t example.com")
	}
	var err error
	if cfg.target, err = scope.Normalize(cfg.target); err != nil {
		return cfg, err
	}
	if cfg.concurrent < 1 {
		return cfg, errors.New("-c must be at least 1")
	}
	if cfg.timeout <= 0 {
		return cfg, errors.New("-timeout must be positive")
	}
	if cfg.out != "" && cfg.out == cfg.json {
		return cfg, errors.New("-o and -json point to the same place")
	}
	cfg.ports = ports.Top100()
	if portList != "" {
		if cfg.ports, err = ports.ParseList(portList); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
