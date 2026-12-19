package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	// ntpEpochOffset is the number of seconds between the NTP epoch
	// (1900-01-01) and the Unix epoch (1970-01-01).
	ntpEpochOffset uint64 = 2208988800
	// ntpPacketSize is the fixed size of an SNTP/NTPv4 packet.
	ntpPacketSize = 48
	// ntpTimeoutMax bounds the per-probe timeout so a bad flag cannot hang.
	ntpTimeoutMax = 30 * time.Second
)

// ntpPacket is the 48-byte SNTP request/response payload. Only the fields
// needed for a clock-skew estimate are decoded.
type ntpPacket struct {
	Flags            byte
	Stratum          byte
	Poll             byte
	Precision        int8
	RootDelay        uint32
	RootDispersion   uint32
	ReferenceID      uint32
	RefSeconds       uint32
	RefFraction      uint32
	OrigSeconds      uint32
	OrigFraction     uint32
	ReceiveSeconds   uint32
	ReceiveFraction  uint32
	TransmitSeconds  uint32
	TransmitFraction uint32
}

// marshalNTPPacket encodes p as a 48-byte network-order SNTP packet.
func marshalNTPPacket(p ntpPacket) []byte {
	b := make([]byte, ntpPacketSize)
	b[0] = p.Flags
	b[1] = p.Stratum
	b[2] = p.Poll
	// #nosec G115 -- int8 -> byte preserves the wire bit pattern.
	b[3] = byte(p.Precision)
	binary.BigEndian.PutUint32(b[4:8], p.RootDelay)
	binary.BigEndian.PutUint32(b[8:12], p.RootDispersion)
	binary.BigEndian.PutUint32(b[12:16], p.ReferenceID)
	binary.BigEndian.PutUint32(b[16:20], p.RefSeconds)
	binary.BigEndian.PutUint32(b[20:24], p.RefFraction)
	binary.BigEndian.PutUint32(b[24:28], p.OrigSeconds)
	binary.BigEndian.PutUint32(b[28:32], p.OrigFraction)
	binary.BigEndian.PutUint32(b[32:36], p.ReceiveSeconds)
	binary.BigEndian.PutUint32(b[36:40], p.ReceiveFraction)
	binary.BigEndian.PutUint32(b[40:44], p.TransmitSeconds)
	binary.BigEndian.PutUint32(b[44:48], p.TransmitFraction)
	return b
}

// unmarshalNTPPacket decodes a 48-byte SNTP packet.
func unmarshalNTPPacket(b []byte) (ntpPacket, error) {
	if len(b) < ntpPacketSize {
		return ntpPacket{}, fmt.Errorf("doctor: ntp: short packet: %d bytes", len(b))
	}
	var p ntpPacket
	p.Flags = b[0]
	p.Stratum = b[1]
	p.Poll = b[2]
	// #nosec G115 -- byte -> int8 preserves the wire bit pattern.
	p.Precision = int8(b[3])
	p.RootDelay = binary.BigEndian.Uint32(b[4:8])
	p.RootDispersion = binary.BigEndian.Uint32(b[8:12])
	p.ReferenceID = binary.BigEndian.Uint32(b[12:16])
	p.RefSeconds = binary.BigEndian.Uint32(b[16:20])
	p.RefFraction = binary.BigEndian.Uint32(b[20:24])
	p.OrigSeconds = binary.BigEndian.Uint32(b[24:28])
	p.OrigFraction = binary.BigEndian.Uint32(b[28:32])
	p.ReceiveSeconds = binary.BigEndian.Uint32(b[32:36])
	p.ReceiveFraction = binary.BigEndian.Uint32(b[36:40])
	p.TransmitSeconds = binary.BigEndian.Uint32(b[40:44])
	p.TransmitFraction = binary.BigEndian.Uint32(b[44:48])
	return p, nil
}

// ntpTime converts an NTP timestamp (seconds since 1900) to UTC time.
func ntpTime(seconds, fraction uint32) time.Time {
	if seconds == 0 && fraction == 0 {
		return time.Time{}
	}
	secs := int64(seconds) - int64(ntpEpochOffset)
	nanos := int64(fraction) * 1_000_000_000 / int64(1<<32)
	return time.Unix(secs, nanos).UTC()
}

// timeToNTP converts a UTC time to an NTP timestamp.
func timeToNTP(t time.Time) (seconds, fraction uint32) {
	unix := t.UTC().Unix()
	if unix < 0 {
		unix = 0
	}
	// #nosec G115 -- bounded by the plausible clock sanity range.
	seconds = uint32(uint64(unix) + ntpEpochOffset)
	nanos := t.UTC().Nanosecond()
	// #nosec G115 -- nanos is [0,1e9).
	fraction = uint32(int64(nanos) * int64(1<<32) / 1_000_000_000)
	return seconds, fraction
}

// ntpOffset computes the clock offset as (serverTransmit - localReceive).
// This is a simple SNTP skew estimate suitable for diagnostics.
func ntpOffset(serverTransmit, localReceive time.Time) time.Duration {
	return serverTransmit.Sub(localReceive)
}

// queryNTP performs a single SNTP query against addr (host or host:port) and
// returns the estimated clock offset (server - local) and the server transmit
// time. A timeout of zero uses a safe default.
func queryNTP(addr string, timeout time.Duration) (time.Duration, time.Time, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if timeout > ntpTimeoutMax {
		timeout = ntpTimeoutMax
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Allow bare hostnames/IPs.
		host = addr
		port = "123"
	}
	if strings.TrimSpace(host) == "" {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: empty server address")
	}
	raddr := net.JoinHostPort(host, port)

	conn, err := net.DialTimeout("udp", raddr, timeout)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: dial %s: %w", raddr, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: deadline: %w", err)
	}

	req := ntpPacket{Flags: 0x23} // LI=0, VN=4, Mode=3 (client)
	now := time.Now()
	req.TransmitSeconds, req.TransmitFraction = timeToNTP(now)
	if _, err := conn.Write(marshalNTPPacket(req)); err != nil {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: write: %w", err)
	}

	buf := make([]byte, ntpPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: read: %w", err)
	}
	receivedAt := time.Now()
	resp, err := unmarshalNTPPacket(buf[:n])
	if err != nil {
		return 0, time.Time{}, err
	}
	serverTransmit := ntpTime(resp.TransmitSeconds, resp.TransmitFraction)
	if serverTransmit.IsZero() {
		return 0, time.Time{}, fmt.Errorf("doctor: ntp: server returned zero transmit timestamp")
	}
	return ntpOffset(serverTransmit, receivedAt), serverTransmit, nil
}
