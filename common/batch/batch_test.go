package batch

import (
	"context"
	"errors"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBatch(t *testing.T) {
	b, _ := New[string](context.Background())
	testBatch(t, b, 2, 2)
}

func TestBatchWithConcurrencyNum(t *testing.T) {
	const limit = 3
	b, _ := New[string](context.Background(), WithConcurrencyNum[string](limit))
	testBatch(t, b, 32, limit)
}

func testBatch(t *testing.T, b *Batch[string], count, limit int) {
	t.Helper()

	var running atomic.Int32
	started := make(chan struct{}, count)
	release := make(chan struct{})
	want := make(map[string]Result[string], count)
	for i := 0; i < count; i++ {
		key := strconv.Itoa(i)
		want[key] = Result[string]{Value: key}
		b.Go(key, func() (string, error) {
			n := running.Add(1)
			defer running.Add(-1)
			assert.LessOrEqual(t, n, int32(limit))

			started <- struct{}{}
			<-release
			// Give other runnable tasks a chance to overlap, even on one CPU.
			runtime.Gosched()
			return key, nil
		})
	}

	// Hold the first batch until all expected tasks are running together.
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for i := 0; i < limit; i++ {
		select {
		case <-started:
		case <-timeout.C:
			close(release)
			b.Wait()
			t.Fatalf("only %d of %d tasks started concurrently", i, limit)
		}
	}
	close(release)

	result, err := b.WaitAndGetResult()
	assert.Nil(t, err)
	assert.Equal(t, want, result)
}

func TestBatchContext(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, ctx := New[string](parent)
	testErr := errors.New("test error")

	b.Go("error", func() (string, error) {
		return "", testErr
	})

	b.Go("ctx", func() (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})

	result, err := b.WaitAndGetResult()

	require.NotNil(t, err)
	assert.Equal(t, "error", err.Key)
	assert.ErrorIs(t, err.Err, testErr)
	assert.ErrorIs(t, result["ctx"].Err, context.Canceled)
}
