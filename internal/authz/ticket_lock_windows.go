//go:build windows

package authz

import "os"

func lockTicketFile(f *os.File) error   { return nil }
func unlockTicketFile(f *os.File) error { return nil }
