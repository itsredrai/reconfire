package pool

import (
	"context"
	"sync/atomic"
	"testing"
)

func TestEachVisitsEveryIndexOnce(t *testing.T) {
	seen := make([]atomic.Int32, 1000)
	Each(context.Background(), 16, len(seen), func(i int) { seen[i].Add(1) })
	for i := range seen {
		if got := seen[i].Load(); got != 1 {
			t.Fatalf("index %d visited %d times", i, got)
		}
	}
	Each(context.Background(), 4, 0, func(int) { t.Fatal("called with nothing to do") })
}

func TestEachStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	Each(ctx, 2, 1000, func(int) {
		calls.Add(1)
		cancel()
	})
	if got := calls.Load(); got > 10 {
		t.Fatalf("%d calls after cancellation", got)
	}
}
