package race

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var errSkipped = errors.New("race: skipped")

func First[T any](ctx context.Context, n int, stagger time.Duration, fn func(context.Context, int) (T, error), closer func(T)) (T, error) {
	var zero T
	if n <= 0 {
		return zero, errors.New("race: nothing to try")
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan struct {
		v   T
		err error
	}, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			if i > 0 && stagger > 0 {
				t := time.NewTimer(time.Duration(i) * stagger)
				defer t.Stop()
				select {
				case <-t.C:
				case <-rctx.Done():
					ch <- struct {
						v   T
						err error
					}{err: errSkipped}
					return
				}
			}
			var v T
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						err = fmt.Errorf("race panic: %v", r)
					}
				}()
				v, err = fn(rctx, i)
			}()
			ch <- struct {
				v   T
				err error
			}{v, err}
		}(i)
	}
	var lastErr error
	for got := 0; got < n; got++ {
		r := <-ch
		if r.err == nil {
			cancel()
			left := n - got - 1
			if left > 0 {
				go func(left int) {
					for ; left > 0; left-- {
						x := <-ch
						if x.err == nil && closer != nil {
							closer(x.v)
						}
					}
				}(left)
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

var _ sync.Mutex
