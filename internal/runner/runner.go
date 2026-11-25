// Package runner executes a fixed set of work items with bounded concurrency.
package runner

import (
	"context"
	"fmt"
	"sync"
)

const MaxConcurrency = 32

// Map applies fn to every input using at most concurrency workers. Results keep
// input order, and fn receives the caller's context so active work can cancel.
func Map[In, Out any](ctx context.Context, inputs []In, concurrency int, fn func(context.Context, In) Out) ([]Out, error) {
	if concurrency < 1 || concurrency > MaxConcurrency {
		return nil, fmt.Errorf("concurrency must be from 1 to %d", MaxConcurrency)
	}
	outputs := make([]Out, len(inputs))
	if len(inputs) == 0 {
		return outputs, nil
	}
	if concurrency > len(inputs) {
		concurrency = len(inputs)
	}

	type job struct {
		index int
		input In
	}
	jobs := make(chan job, len(inputs))
	for index, input := range inputs {
		jobs <- job{index: index, input: input}
	}
	close(jobs)

	var workers sync.WaitGroup
	workers.Add(concurrency)
	for range concurrency {
		go func() {
			defer workers.Done()
			for item := range jobs {
				outputs[item.index] = fn(ctx, item.input)
			}
		}()
	}
	workers.Wait()
	return outputs, nil
}
