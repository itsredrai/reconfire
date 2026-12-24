# reconfire

[![ci](https://github.com/itsredrai/reconfire/actions/workflows/ci.yml/badge.svg)](https://github.com/itsredrai/reconfire/actions/workflows/ci.yml)

A single-binary recon pipeline with no dependencies. Point it at an apex domain
and it goes through the whole stack: subdomains, live HTTP services, the
technology behind them, open ports and findings. The result is a Markdown report,
a JSON file, or both.

**Scan only systems that you own or have written permission to test.** The port
scan and the HTTP probes connect to the target directly.

## Pipeline

```
crt.sh, hackertarget, wayback     →  unique hostnames
                                     │
                                     ▼
              parallel HTTPS and HTTP probe (TLS, headers, body)
                                     │
                                     ▼
                technology fingerprint (40+ technologies)
                                     │
                                     ▼
              scan of 100 common TCP ports, banner grab
                                     │
                                     ▼
              rule-based findings (exposed services, old
             versions, certificates, security headers, …)
                                     │
                                     ▼
                      Markdown and JSON report
```

## Install

```bash
go install github.com/itsredrai/reconfire@latest
```

Or from source:

```bash
git clone https://github.com/itsredrai/reconfire
cd reconfire
make build
```

Go 1.23 or newer is required.

## Run

```bash
reconfire -t example.com
reconfire -t example.com -o example.md -json example.json
reconfire -t example.com -ports 22,80,443,8080-8090
reconfire -t example.com -no-ports
reconfire -t example.com -o "" -json - | jq '.findings[]'
```

| flag | default | description |
|---|---|---|
| `-t` | _required_ | apex domain; a URL works too |
| `-o` | `report.md` | Markdown report path, `-` for stdout, empty for none |
| `-json` | | JSON report path, `-` for stdout |
| `-c` | `24` | concurrent HTTP probes; the port scan opens four times as many connections |
| `-timeout` | `8s` | time limit for one probe with its redirects; the subdomain sources get at least 30 seconds |
| `-ports` | 100 common | ports and ranges, for example `22,80,8080-8090` |
| `-no-ports` | | skip the port scan |
| `-no-probe` | | skip HTTP probing |
| `-no-cve` | | skip findings |
| `-private` | | also scan names that resolve to private addresses |
| `-v` | | verbose log |
| `-version` | | print the version |

Progress goes to stderr. Ctrl+C stops the scan and still writes what was found, a
second Ctrl+C quits at once.

Exit codes: `0` finished, `1` a report could not be written, `2` bad arguments,
`130` interrupted.

## Findings

Findings are sorted from `critical` to `info`. They come from what the servers
send and which ports answer, so check each one before you act on it.

| area | what is reported |
|---|---|
| Exposed services | Docker, Redis, MongoDB, Elasticsearch, etcd, Kubelet, SMB, databases, remote desktops |
| Panels | phpMyAdmin, Jenkins, Kibana, Grafana, sites that open on a WordPress login |
| Versions | PHP without security fixes, old nginx, versions told by the `Server` header |
| TLS | expired or soon expiring certificates, wrong name, TLS 1.1 and older |
| Headers | HSTS, CSP, framing, `nosniff`, plain HTTP without a redirect |

## How it behaves

- A name that resolves to a loopback, private or link-local address is skipped,
  so a stray DNS record does not make the tool scan your own network.
- Hosts that share an address are port-scanned once.
- An address that answers on almost every port gives no port findings: that is
  usually a firewall or a VPN client on your side, not a hundred services.
- Redirects are followed only within the same host and scheme. Any other is
  recorded and left alone.
- Whatever a server sends is cleaned and escaped before it gets into the Markdown
  report.
- A subdomain source that fails is named in the log and the others are still used.
- Both reports say which stages were skipped, failed or interrupted.

## Layout

```
.
├── main.go
└── internal/
    ├── scope/        target, hostname and address checks
    ├── subdomains/   passive sources
    ├── crawl/        HTTP probe, TLS, headers
    ├── fingerprint/  technology signatures
    ├── ports/        TCP scan, banner grab
    ├── cve/          finding rules
    ├── report/       Markdown and JSON output
    ├── pool/         worker pool
    └── text/         cleaning of untrusted text
```

## Development

```bash
make test
make lint
```

## License

MIT
