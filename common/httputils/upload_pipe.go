package httputils

import (
	"io"
	"sync"
)

// NewUploadPipe is for unknown-length request bodies read directly by a
// transport that writes each chunk synchronously before reading the next.
func NewUploadPipe() (*io.PipeReader, *UploadWriter) {
	r, w := io.Pipe()
	return r, &UploadWriter{PipeWriter: w}
}

// UploadWriter waits for the transport's next body read. This does not
// guarantee peer delivery or prevent a reset from discarding queued data.
type UploadWriter struct {
	*io.PipeWriter
	mu sync.Mutex
}

func (w *UploadWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.PipeWriter.Write(p)
	if err == nil && n > 0 {
		// Even an empty pipe write needs a matching read.
		_, _ = w.PipeWriter.Write(nil)
	}
	return n, err
}
