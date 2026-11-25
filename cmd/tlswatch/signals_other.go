//go:build !unix

package main

import "os"

func terminationSignals() []os.Signal { return []os.Signal{os.Interrupt} }

func reloadSignals() (<-chan os.Signal, func()) { return nil, func() {} }
