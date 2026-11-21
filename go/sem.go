package main

import "context"

// Sem 是带上下文的计数信号量。
type Sem chan struct{}

func NewSem(n int) Sem {
	if n < 1 {
		n = 1
	}
	return make(Sem, n)
}

func (s Sem) Acquire(ctx context.Context) error {
	select {
	case s <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s Sem) Release() { <-s }
