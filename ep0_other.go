//go:build !windows && !(linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

const supportsEP0 = false

type ep0Dev struct{}

func openEP0(string) (*ep0Dev, error)              { return nil, errNoEP0 }
func (e *ep0Dev) read(uint16, int) ([]byte, error) { return nil, errNoEP0 }
func (e *ep0Dev) close()                           {}
