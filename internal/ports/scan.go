package ports

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type HostScan struct {
	Host string
	Open []Result
}

type Result struct {
	Port    int
	Service string
	Banner  string
}

type Options struct {
	Concurrent int
	Timeout    time.Duration
}

func ScanMany(ctx context.Context, hosts []string, ports []int, opts Options) ([]HostScan, error) {
	if opts.Concurrent <= 0 {
		opts.Concurrent = 256
	}
	if opts.Timeout == 0 {
		opts.Timeout = 2 * time.Second
	}
	out := make([]HostScan, 0, len(hosts))
	mu := sync.Mutex{}
	sem := make(chan struct{}, opts.Concurrent)
	var wg sync.WaitGroup

	for _, host := range hosts {
		host := host
		hs := HostScan{Host: host}
		var hostMu sync.Mutex
		for _, p := range ports {
			p := p
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				r, ok := dial(ctx, host, p, opts.Timeout)
				if ok {
					hostMu.Lock()
					hs.Open = append(hs.Open, r)
					hostMu.Unlock()
				}
			}()
		}
		wg.Wait()
		sort.Slice(hs.Open, func(i, j int) bool { return hs.Open[i].Port < hs.Open[j].Port })
		mu.Lock()
		out = append(out, hs)
		mu.Unlock()
	}
	return out, nil
}

func dial(ctx context.Context, host string, port int, timeout time.Duration) (Result, bool) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, false
	}
	defer conn.Close()
	r := Result{Port: port, Service: ServiceName(port)}
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	if n > 0 {
		r.Banner = strings.TrimSpace(string(buf[:n]))
	}
	return r, true
}

func ParseList(s string) []int {
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			r := strings.SplitN(p, "-", 2)
			a, _ := strconv.Atoi(r[0])
			b, _ := strconv.Atoi(r[1])
			for i := a; i <= b; i++ {
				out = append(out, i)
			}
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

func Top100() []int {
	return []int{
		7, 9, 13, 20, 21, 22, 23, 25, 26, 37,
		53, 67, 68, 69, 79, 80, 88, 110, 111, 113,
		119, 123, 135, 137, 138, 139, 143, 161, 162, 179,
		199, 389, 427, 443, 444, 445, 465, 500, 513, 514,
		515, 543, 544, 548, 554, 587, 631, 636, 646, 873,
		902, 990, 993, 995, 1025, 1080, 1194, 1433, 1521, 1701,
		1723, 1812, 1813, 2049, 2082, 2083, 2222, 2375, 2376, 2483,
		2484, 3000, 3128, 3268, 3269, 3306, 3389, 3690, 4000, 4040,
		4369, 5000, 5432, 5601, 5672, 5800, 5900, 5984, 6379, 6443,
		7474, 7687, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9200, 27017,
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
	80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
	465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
	5432: "postgres", 5601: "kibana", 5984: "couchdb",
	6379: "redis", 6443: "kubernetes", 8000: "http-alt", 8080: "http-alt",
	8443: "https-alt", 9000: "minio", 9200: "elastic", 27017: "mongo",
	2375: "docker", 2376: "docker-tls", 11211: "memcached",
}
