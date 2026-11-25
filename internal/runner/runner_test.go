package runner

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestMapBoundsConcurrencyAndPreservesOrder(t *testing.T) {
	const workers = 4
	inputs := make([]int, 100)
	for index := range inputs {
		inputs[index] = index
	}
	var active, maxActive atomic.Int32
	outputs, err := Map(context.Background(), inputs, workers, func(_ context.Context, value int) int {
		current := active.Add(1)
		for previous := maxActive.Load(); current > previous && !maxActive.CompareAndSwap(previous, current); previous = maxActive.Load() {
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		return value * 2
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := maxActive.Load(); got < 2 || got > workers {
		t.Fatalf("maximum active work = %d, want 2..%d", got, workers)
	}
	for index, got := range outputs {
		if want := index * 2; got != want {
			t.Fatalf("output[%d] = %d, want %d", index, got, want)
		}
	}
}

func TestMapPassesCancellationToWork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outputs, err := Map(ctx, []int{1, 2, 3}, 2, func(ctx context.Context, value int) bool {
		return ctx.Err() != nil && value > 0
	})
	if err != nil {
		t.Fatal(err)
	}
	for index, canceled := range outputs {
		if !canceled {
			t.Errorf("work item %d did not receive canceled context", index)
		}
	}
}

func TestMapRejectsInvalidConcurrency(t *testing.T) {
	for _, concurrency := range []int{0, MaxConcurrency + 1} {
		if _, err := Map(context.Background(), []int{1}, concurrency, func(_ context.Context, value int) int {
			return value
		}); err == nil {
			t.Errorf("Map concurrency %d succeeded", concurrency)
		}
	}
}
