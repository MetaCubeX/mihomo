package route

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

const ctxKeyLocalClient = contextKey("local client")
const localDoHPath = "/dns-query"

// LocalClient calls the running mihomo core in-process. All clients share the
// same core. Only give trusted code access, as no controller secret is checked.
type LocalClient struct {
	handler http.Handler
}

// NewLocalClient builds the controller API without opening a listener.
// When DNS is enabled, /dns-query accepts DoH GET and POST requests.
// Configure SetEmbedMode and Register before creating the client.
func NewLocalClient() *LocalClient {
	return &LocalClient{handler: router(false, "", localDoHPath, Cors{})}
}

func localRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if method == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.Contains(path, "#") {
		return nil, errors.New("invalid local API method or path")
	}
	ctx = context.WithValue(ctx, ctxKeyLocalClient, true)
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.RequestURI = req.URL.RequestURI()
	if len(body) > 0 {
		if req.URL.Path == localDoHPath {
			req.Header.Set("Content-Type", "application/dns-message")
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	return req, nil
}

// Call returns the status and body, including API errors. For streams it
// returns the first non-empty flush. Use a deadline when waiting for events.
//
// This example reads the current connection snapshot.
//
//	code, data, err := client.Call(ctx, "GET", "/connections", nil)
//	if err != nil {
//		return err
//	}
//	fmt.Println(code, string(data))
func (c *LocalClient) Call(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := localRequest(callCtx, method, path, body)
	if err != nil {
		return 0, nil, err
	}
	var code int
	var data []byte
	c.serve(req, func(status int, p []byte) {
		code, data = status, p
		cancel()
	})
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	return code, data, nil
}

// Subscribe copies the body and starts the request asynchronously.
// The callback receives the HTTP status code with each non-empty flush and
// any remaining response body, including API errors. An empty response
// triggers one callback with the status code and nil data.
// Cancel the context or call the returned function to stop the subscription.
//
// This example receives a connection snapshot immediately and then every
// second until ctx is canceled.
//
//	stop, err := client.Subscribe(ctx, "GET", "/connections?interval=1000", nil, func(code int, data []byte) {
//		fmt.Println(code, string(data))
//	})
//	if err != nil {
//		return err
//	}
//	defer stop()
//	<-ctx.Done()
func (c *LocalClient) Subscribe(ctx context.Context, method, path string, body []byte, callback func(code int, data []byte)) (func(), error) {
	if callback == nil {
		return nil, errors.New("nil subscription callback")
	}
	req, err := localRequest(ctx, method, path, bytes.Clone(body))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	go func() {
		defer cancel()
		c.serve(req.WithContext(ctx), callback)
	}()
	return cancel, nil
}

func (c *LocalClient) serve(req *http.Request, callback func(int, []byte)) {
	w := &localWriter{
		ResponseRecorder: httptest.NewRecorder(),
		ctx:              req.Context(),
		callback:         callback,
	}
	c.handler.ServeHTTP(w, req)
	if w.ctx.Err() == nil && (!w.sent || w.Body.Len() > 0) {
		callback(w.Code, w.Body.Bytes())
	}
}

type localWriter struct {
	*httptest.ResponseRecorder
	ctx      context.Context
	callback func(int, []byte)
	sent     bool
}

func (w *localWriter) Flush() {
	if w.ctx.Err() != nil || w.Body.Len() == 0 {
		return
	}
	data := w.Body.Bytes()
	w.Body = new(bytes.Buffer)
	w.sent = true
	w.callback(w.Code, data)
}
