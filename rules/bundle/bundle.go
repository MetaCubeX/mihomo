package bundle

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/sevenzip"
)

func MakeBundleFile(path string) resource.BundleFile {
	if path == "" {
		return nil
	}
	return func() (fs.File, error) {
		return Open(path)
	}
}

func Open(path string) (fs.File, error) {
	r, err := sevenzip.OpenReader(C.Path.BundleMRS())
	if err != nil {
		return nil, fmt.Errorf("open bundle file error: %w", err)
	}
	f, err := openEntry(r, path)
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("open path in bundle file error: %w", err)
	}
	return file{f, r}, nil
}

func openEntry(r *sevenzip.ReadCloser, path string) (fs.File, error) {
	// Each Open uses a fresh reader. For a single file, scanning the headers
	// avoids building and sorting sevenzip's entire filesystem index.
	if fs.ValidPath(path) && path != "." && !strings.Contains(path, `\`) {
		for _, entry := range r.File {
			if entry.Name != path {
				continue
			}
			rc, err := entry.Open()
			if err != nil {
				return nil, err
			}
			return entryFile{rc, entry.FileInfo()}, nil
		}
	}
	// Let sevenzip handle directories, normalized names and path errors.
	return r.Open(path)
}

// File.Open only guarantees an io.ReadCloser, including for empty files.
type entryFile struct {
	io.ReadCloser
	info fs.FileInfo
}

func (f entryFile) Stat() (fs.FileInfo, error) {
	return f.info, nil
}

type file struct {
	fs.File
	closer io.Closer
}

func (f file) Close() error {
	err1 := f.File.Close()
	err2 := f.closer.Close()
	return errors.Join(err1, err2)
}
