package race

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var errSkipped = errors.New("race: skipped")

type result[T any] struct {
	v   T
	err error
}

func First[T any](ctx context.Context, n int, stagger time.Duration, fn func(context.Context, int) (T, error), closer func(T)) (T, error) {
	var zero T
	if n <= 0 {
		return zero, errors.New("race: nothing to try")
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan result[T], n)
	for i := 0; i < n; i++ {
		go func(i int) {
			if i > 0 && stagger > 0 {
				t := time.NewTimer(time.Duration(i) * stagger)
				defer t.Stop()
				select {
				case <-t.C:
				case <-rctx.Done():
					ch <- result[T]{err: errSkipped}
					return
				}
			}
			var r result[T]
			func() {
				defer func() {
					if p := recover(); p != nil {
						r.err = fmt.Errorf("race panic: %v", p)
					}
				}()
				r.v, r.err = fn(rctx, i)
			}()
			ch <- r
		}(i)
	}
	var lastErr error
	for got := 0; got < n; got++ {
		r := <-ch
		if r.err == nil {
			cancel()
			if left := n - got - 1; left > 0 {
				go func() {
					for ; left > 0; left-- {
						if x := <-ch; x.err == nil && closer != nil {
							closer(x.v)
						}
					}
				}()
			}
			return r.v, nil
		}
		if !errors.Is(r.err, errSkipped) {
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("race: all attempts skipped")
	}
	return zero, lastErr
}
