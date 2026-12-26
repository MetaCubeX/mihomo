package runtime

import (
	"errors"
	"io"
	"net"
	"sync"
)

type halfCloser interface {
	CloseWrite() error
}

type aborter interface {
	Abort() error
}

func closeWrite(c net.Conn) error {
	if h, ok := c.(halfCloser); ok {
		return h.CloseWrite()
	}
	return nil
}

func abortStream(c net.Conn) {
	if a, ok := c.(aborter); ok {
		_ = a.Abort()
	} else {
		if l, ok := c.(interface{ SetLinger(int) error }); ok {
			_ = l.SetLinger(0)
		}
		_ = c.Close()
	}
}

func pipe(dst, src net.Conn) error {
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	return closeWrite(dst)
}

func Ferry(local, remote net.Conn) {
	var once sync.Once
	finish := func(err error) {
		once.Do(func() {
			if err != nil {
				abortStream(local)
				abortStream(remote)
			}
			_ = local.Close()
			_ = remote.Close()
		})
	}
	pump := func(dst, src net.Conn) {
		err := pipe(dst, src)
		if err == nil {
			return
		}
		if errors.Is(err, net.ErrClosed) {
			finish(nil)
		} else {
			finish(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(remote, local)
	}()
	pump(local, remote)
	<-done
	finish(nil)
}
