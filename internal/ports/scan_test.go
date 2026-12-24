package ports

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func listen(t *testing.T, banner string, accepted *atomic.Int32) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Write([]byte(banner))
			conn.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func names(table map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		raw, ok := table[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, a := range raw {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func TestScanManyScansASharedAddressOnce(t *testing.T) {
	var accepted atomic.Int32
	port := listen(t, "\xff\xfbSSH-2.0-Test\r\n", &accepted)
	got, err := ScanMany(context.Background(), []string{"a.test", "b.test", "gone.test"}, []int{port}, Options{
		AllowPrivate: true,
		Lookup:       names(map[string][]string{"a.test": {"127.0.0.1"}, "b.test": {"::ffff:127.0.0.1"}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	open := []Result{{Port: port, Service: ServiceName(port), Banner: "SSH-2.0-Test"}}
	want := []HostScan{
		{Host: "a.test", Addr: "127.0.0.1", Open: open},
		{Host: "b.test", Addr: "127.0.0.1", Open: open},
		{Host: "gone.test", Note: Unresolved, Open: []Result{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connections to one address, want 1", n)
	}
}

func TestScanManyLeavesPrivateAddressesAlone(t *testing.T) {
	var accepted atomic.Int32
	port := listen(t, "", &accepted)
	got, err := ScanMany(context.Background(), []string{"local.test"}, []int{port}, Options{
		Lookup: names(map[string][]string{"local.test": {"127.0.0.1", "10.0.0.1"}}),
	})
	if err != nil || got[0].Note != Private || len(got[0].Open) != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("%d connections to a private address", n)
	}
}

func TestScanManyMarksAnAddressThatAnswersEverywhere(t *testing.T) {
	var accepted atomic.Int32
	var list []int
	for range fewPorts {
		list = append(list, listen(t, "", &accepted))
	}
	got, err := ScanMany(context.Background(), []string{"a.test"}, list, Options{
		AllowPrivate: true,
		Lookup:       names(map[string][]string{"a.test": {"127.0.0.1"}}),
	})
	if err != nil || got[0].Note != Everything || len(got[0].Open) != fewPorts {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestScanManyStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	got, err := ScanMany(ctx, []string{"a.test"}, Top100(), Options{Lookup: names(nil)})
	if !errors.Is(err, context.Canceled) || len(got) != 1 || got[0].Host != "a.test" {
		t.Errorf("got %+v, %v", got, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("did not stop at once")
	}
}

func TestParseList(t *testing.T) {
	got, err := ParseList(" 443, 80,8080-8082,80 ,")
	if err != nil || !reflect.DeepEqual(got, []int{80, 443, 8080, 8081, 8082}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", ",", "http", "0", "65536", "90-80", "1-", "-5", "1-99999999"} {
		if got, err := ParseList(bad); err == nil {
			t.Errorf("ParseList(%q) = %v, want an error", bad, got)
		}
	}
}

func TestTop100(t *testing.T) {
	top := Top100()
	if len(top) != 100 {
		t.Errorf("%d ports", len(top))
	}
	if !slices.IsSorted(top) || len(slices.Compact(slices.Clone(top))) != len(top) {
		t.Error("ports are not sorted and unique")
	}
}
