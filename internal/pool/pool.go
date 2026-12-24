package pool

import (
	"context"
	"sync"
)

func Each(ctx context.Context, workers, n int, fn func(int)) {
	next := make(chan int)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(next)
	for range min(max(workers, 1), n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				fn(i)
			}
		}()
	}
	for i := range n {
		if ctx.Err() != nil {
			return
		}
		select {
		case next <- i:
		case <-ctx.Done():
			return
		}
	}
}
