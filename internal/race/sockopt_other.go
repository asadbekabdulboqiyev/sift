//go:build !linux

package race

import "net"

func setTCPQuickAck(conn net.Conn) { _ = conn }
