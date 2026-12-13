//go:build !wasip1

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "build WASM reactor with: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o plugin.wasm .")
	os.Exit(2)
}
