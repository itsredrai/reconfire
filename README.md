# reconfire

A single-binary recon pipeline. Point it at an apex domain and it walks the
whole stack: subdomain enumeration → live HTTP probing → tech fingerprint →
top-100 port scan → header/version-based finding match → Markdown report.

## Pipeline

```
crt.sh / hackertarget / wayback   →  unique hostnames
                                     │
                                     ▼
              parallel HTTPS+HTTP probe (TLS, headers, body)
                                     │
                                     ▼
                fingerprint engine (≈40 web techs)
                                     │
                                     ▼
                  top-100 TCP scan + banner grab
                                     │
                                     ▼
          rule-based findings (missing security headers,
            EOL versions, exposed admin panels, …)
                                     │
                                     ▼
                       Markdown report
```

## Install

```bash
git clone https://github.com/hautry/reconfire
cd reconfire
make build
```

## Run

```bash
./bin/reconfire -t example.com
./bin/reconfire -t example.com -o /tmp/example.md -c 32
./bin/reconfire -t example.com -no-ports -no-cve
./bin/reconfire -t example.com -ports 22,80,443,8080-8090
```

Flags:

| flag | default | description |
|---|---|---|
| `-t` | _required_ | apex domain |
| `-o` | `report.md` | output report path |
| `-c` | `24` | concurrency level |
| `-ports` | top 100 | comma/range port list |
| `-no-ports` | | skip TCP scan |
| `-no-probe` | | skip HTTP probing |
| `-no-cve` | | skip finding matcher |
| `-timeout` | `8s` | per-request timeout |

## Output

Reconfire writes a single Markdown file with:

- discovered subdomains
- HTTP probes table (status, server, detected tech, page title)
- open ports per host
- findings sorted by severity (`critical → low → info`)
- timestamped scan log

Use `-o /dev/stdout` to print to terminal.

## Layout

```
.
├── main.go
├── internal/
│   ├── subdomains/  passive enum (crt.sh, hackertarget, wayback)
│   ├── crawl/       HTTPS+HTTP probe, TLS, headers
│   ├── fingerprint/ tech detection (≈40 signatures)
│   ├── ports/       top-100 TCP scan, banner grab
│   ├── cve/         rule-based finding matcher
│   └── report/      Markdown writer + structured log
└── Makefile
```

## License

MIT
