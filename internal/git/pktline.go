package git

import (
	"errors"
	"fmt"
	"io"
	"strconv"
)

type pktKind int

const (
	pktEOF pktKind = iota
	pktData
	pktFlush       // 0000
	pktDelim       // 0001 (protocol v2)
	pktResponseEnd // 0002 (protocol v2)
)

const (
	maxPktLineLen   = 65520
	maxSidebandData = maxPktLineLen - 5 // 4-byte length + 1-byte channel

	sidebandPack     byte = 1
	sidebandProgress byte = 2
	sidebandError    byte = 3
)

func readPkt(r io.Reader) (pktKind, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return pktEOF, nil, io.EOF
		}
		return pktEOF, nil, err
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
	if err != nil {
		return pktEOF, nil, fmt.Errorf("invalid pkt-line header %q: %w", string(hdr[:]), err)
	}
	switch n {
	case 0:
		return pktFlush, nil, nil
	case 1:
		return pktDelim, nil, nil
	case 2:
		return pktResponseEnd, nil, nil
	case 3:
		return pktEOF, nil, errors.New("invalid pkt-line length 0003")
	}
	if n > maxPktLineLen {
		return pktEOF, nil, fmt.Errorf("pkt-line length %d exceeds maximum %d", n, maxPktLineLen)
	}
	payload := make([]byte, n-4)
	if len(payload) > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return pktEOF, nil, err
		}
	}
	return pktData, payload, nil
}

func writePkt(w io.Writer, payload []byte) error {
	total := len(payload) + 4
	if total > maxPktLineLen {
		return fmt.Errorf("pkt-line payload too large: %d", len(payload))
	}
	var hdr [4]byte
	const hexDigits = "0123456789abcdef"
	hdr[0] = hexDigits[(total>>12)&0xf]
	hdr[1] = hexDigits[(total>>8)&0xf]
	hdr[2] = hexDigits[(total>>4)&0xf]
	hdr[3] = hexDigits[total&0xf]
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func writePktString(w io.Writer, s string) error {
	return writePkt(w, []byte(s))
}

func writeFlush(w io.Writer) error {
	_, err := io.WriteString(w, "0000")
	return err
}

func writeDelim(w io.Writer) error {
	_, err := io.WriteString(w, "0001")
	return err
}

// sidebandWriter multiplexes arbitrary byte streams onto a Git side-band
// pkt-line channel (1 = pack/data, 2 = progress, 3 = error).
type sidebandWriter struct {
	w        io.Writer
	channel  byte
	maxChunk int
}

func newSidebandWriter(w io.Writer, channel byte, maxChunk int) *sidebandWriter {
	if maxChunk <= 0 || maxChunk > maxSidebandData {
		maxChunk = maxSidebandData
	}
	return &sidebandWriter{w: w, channel: channel, maxChunk: maxChunk}
}

func (s *sidebandWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), s.maxChunk)
		buf := make([]byte, 1+n)
		buf[0] = s.channel
		copy(buf[1:], p[:n])
		if err := writePkt(s.w, buf); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}
