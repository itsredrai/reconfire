package ports

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsredrai/reconfire/internal/pool"
	"github.com/itsredrai/reconfire/internal/scope"
	"github.com/itsredrai/reconfire/internal/text"
)

const (
	lookupWorkers = 32
	lookupTimeout = 5 * time.Second
	bannerTimeout = 500 * time.Millisecond

	fewPorts = 20

	Unresolved = "does not resolve"
	Private    = "resolves to a private address"
	Everything = "answers on almost every port, probably a firewall or a VPN client"
)

type HostScan struct {
	Host string   `json:"host"`
	Addr string   `json:"address,omitempty"`
	Note string   `json:"note,omitempty"`
	Open []Result `json:"open"`
}

type Result struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

type Options struct {
	Concurrent   int
	Timeout      time.Duration
	AllowPrivate bool
	Lookup       func(ctx context.Context, host string) ([]netip.Addr, error)
}

func ScanMany(ctx context.Context, hosts []string, ports []int, opts Options) ([]HostScan, error) {
	if opts.Concurrent <= 0 {
		opts.Concurrent = 96
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 1500 * time.Millisecond
	}
	if opts.Lookup == nil {
		opts.Lookup = lookup
	}

	out := make([]HostScan, len(hosts))
	addrs := make([]netip.Addr, len(hosts))
	for i, host := range hosts {
		out[i] = HostScan{Host: host, Open: []Result{}}
	}
	pool.Each(ctx, lookupWorkers, len(hosts), func(i int) {
		addrs[i], out[i].Note = pick(ctx, hosts[i], opts)
	})

	var unique []netip.Addr
	place := map[netip.Addr]int{}
	for _, addr := range addrs {
		if _, known := place[addr]; addr.IsValid() && !known {
			place[addr] = len(unique)
			unique = append(unique, addr)
		}
	}

	open := make([][]Result, len(unique))
	var mu sync.Mutex
	pool.Each(ctx, opts.Concurrent, len(unique)*len(ports), func(i int) {
		at := i % len(unique)
		if r, ok := dial(ctx, unique[at], ports[i/len(unique)], opts.Timeout); ok {
			mu.Lock()
			open[at] = append(open[at], r)
			mu.Unlock()
		}
	})
	for _, found := range open {
		slices.SortFunc(found, func(a, b Result) int { return cmp.Compare(a.Port, b.Port) })
	}

	for i, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		out[i].Addr = addr.String()
		found := open[place[addr]]
		if found != nil {
			out[i].Open = found
		}
		if len(ports) >= fewPorts && len(found)*10 >= len(ports)*9 {
			out[i].Note = Everything
		}
	}
	return out, ctx.Err()
}

func pick(ctx context.Context, host string, opts Options) (netip.Addr, string) {
	limited, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	found, err := opts.Lookup(limited, host)
	if ctx.Err() != nil {
		return netip.Addr{}, ""
	}
	if err != nil || len(found) == 0 {
		return netip.Addr{}, Unresolved
	}
	var v6 netip.Addr
	for _, addr := range found {
		addr = addr.Unmap()
		if !opts.AllowPrivate && !scope.Public(addr) {
			continue
		}
		if addr.Is4() {
			return addr, ""
		}
		if !v6.IsValid() {
			v6 = addr
		}
	}
	if v6.IsValid() {
		return v6, ""
	}
	return netip.Addr{}, Private
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
}

func dial(ctx context.Context, addr netip.Addr, port int, timeout time.Duration) (Result, bool) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		return Result{}, false
	}
	defer conn.Close()
	r := Result{Port: port, Service: ServiceName(port)}
	if err := conn.SetReadDeadline(time.Now().Add(bannerTimeout)); err != nil {
		return r, true
	}
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	r.Banner = text.Clean(string(buf[:n]))
	return r, true
}

func ParseList(s string) ([]int, error) {
	seen := map[int]struct{}{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		from, to, ranged := strings.Cut(part, "-")
		first, err := parsePort(from)
		if err != nil {
			return nil, err
		}
		last := first
		if ranged {
			if last, err = parsePort(to); err != nil {
				return nil, err
			}
		}
		if last < first {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		for p := first; p <= last; p++ {
			seen[p] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("no ports in %q", s)
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func Top100() []int {
	return []int{
		7, 9, 13, 20, 21, 22, 23, 25, 26, 37,
		53, 79, 80, 88, 110, 111, 113, 119, 135, 139,
		143, 179, 199, 389, 427, 443, 444, 445, 465, 513,
		514, 515, 543, 544, 548, 554, 587, 631, 636, 646,
		873, 902, 990, 993, 995, 1025, 1080, 1433, 1521, 1723,
		2049, 2082, 2083, 2222, 2375, 2376, 2379, 2483, 2484, 3000,
		3128, 3268, 3269, 3306, 3389, 3690, 4000, 4040, 4369, 5000,
		5432, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6379, 6443,
		7474, 7687, 8000, 8008, 8080, 8081, 8086, 8200, 8443, 8500,
		8888, 9000, 9090, 9092, 9200, 9300, 10250, 11211, 15672, 27017,
	}
}

func ServiceName(p int) string {
	if name, ok := services[p]; ok {
		return name
	}
	return fmt.Sprintf("tcp/%d", p)
}

var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios", 143: "imap", 179: "bgp", 389: "ldap", 443: "https",
	445: "smb", 465: "smtps", 548: "afp", 554: "rtsp", 587: "smtp",
	631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps",
	995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp",
	2049: "nfs", 2082: "cpanel", 2083: "cpanel-tls", 2222: "ssh-alt", 2375: "docker",
	2376: "docker-tls", 2379: "etcd", 3000: "http-alt", 3128: "squid", 3306: "mysql",
	3389: "rdp", 3690: "svn", 5432: "postgres", 5601: "kibana", 5672: "amqp",
	5900: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm-tls", 6379: "redis",
	6443: "kubernetes", 7474: "neo4j", 7687: "neo4j-bolt", 8000: "http-alt", 8080: "http-alt",
	8081: "http-alt", 8086: "influxdb", 8200: "vault", 8443: "https-alt", 8500: "consul",
	8888: "http-alt", 9000: "minio", 9090: "prometheus", 9092: "kafka", 9200: "elastic",
	9300: "elastic-node", 10250: "kubelet", 11211: "memcached", 15672: "rabbitmq", 27017: "mongo",
}
