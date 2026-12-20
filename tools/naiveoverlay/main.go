// Command naiveoverlay prints a Go build overlay for the optional Naive source.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type overlay struct {
	Replace map[string]string
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: naiveoverlay <repository root>")
		os.Exit(2)
	}
	root, err := filepath.Abs(os.Args[1])
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve repository root:", err)
		os.Exit(1)
	}
	outbound := filepath.Join(root, "adapter", "outbound")
	mappings := make(map[string]string, 2)
	for _, filename := range []string{"naive.go", "naive_test.go"} {
		dst := filepath.Join(outbound, "cronet_"+filename)
		src := filepath.Join(outbound, "testdata", "naive", filename)
		if _, err := os.Lstat(dst); err == nil {
			fmt.Fprintln(os.Stderr, "refusing to overlay existing file:", dst)
			os.Exit(1)
		} else if !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "check overlay target:", err)
			os.Exit(1)
		}
		info, err := os.Stat(src)
		if err != nil || !info.Mode().IsRegular() {
			fmt.Fprintln(os.Stderr, "invalid Naive source:", src)
			os.Exit(1)
		}
		mappings[dst] = src
	}
	if err := json.NewEncoder(os.Stdout).Encode(overlay{Replace: mappings}); err != nil {
		fmt.Fprintln(os.Stderr, "write overlay:", err)
		os.Exit(1)
	}
}
