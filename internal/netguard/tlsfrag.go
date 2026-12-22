package netguard

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"time"
)

const (
	tlsRecordTypeHandshake  = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsSNIHostNameType      = 0x00
	maxTLSRecordFragment    = 16384
)

// SplitTLSClientHelloAtSNI parses a complete single-record TLSPlaintext ClientHello
// (record type 0x16, version 0x03xx, handshake type 0x01), locates the SNI extension (0x0000)
// hostname byte range [sniStart, sniEnd) inside the handshake payload, and splits the
// ClientHello into 2-3 valid TLSPlaintext records whose boundaries cut directly across the
// SNI hostname so single-record DPI inspection cannot observe the full hostname.
// Returns nil if hello is not a single complete ClientHello record with a splittable SNI.
func SplitTLSClientHelloAtSNI(hello []byte) [][]byte {
	if len(hello) < 5 || hello[0] != tlsRecordTypeHandshake {
		return nil
	}
	if hello[1] != 0x03 || hello[2] > 0x04 {
		return nil
	}
	recLen := int(binary.BigEndian.Uint16(hello[3:5]))
	if recLen <= 0 || recLen > maxTLSRecordFragment || 5+recLen != len(hello) {
		return nil
	}
	payload := hello[5:]
	sniStart, sniEnd, ok := findClientHelloSNIRange(payload)
	if !ok {
		return nil
	}
	sniLen := sniEnd - sniStart
	if sniLen < 2 {
		return nil
	}

	verHi, verLo := hello[1], hello[2]
	wrapRecord := func(frag []byte) []byte {
		rec := make([]byte, 5+len(frag))
		rec[0] = tlsRecordTypeHandshake
		rec[1] = verHi
		rec[2] = verLo
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(frag)))
		copy(rec[5:], frag)
		return rec
	}

	if sniLen >= 4 {
		cut1 := sniStart + sniLen/3
		cut2 := sniStart + (2*sniLen)/3
		if cut1 > sniStart && cut2 > cut1 && cut2 < sniEnd {
			return [][]byte{
				wrapRecord(payload[:cut1]),
				wrapRecord(payload[cut1:cut2]),
				wrapRecord(payload[cut2:]),
			}
		}
	}
	mid := sniStart + sniLen/2
	if mid <= sniStart || mid >= sniEnd {
		return nil
	}
	return [][]byte{
		wrapRecord(payload[:mid]),
		wrapRecord(payload[mid:]),
	}
}

func findClientHelloSNIRange(payload []byte) (start, end int, ok bool) {
	if len(payload) < 4 || payload[0] != tlsHandshakeClientHello {
		return 0, 0, false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen <= 0 || 4+hsLen > len(payload) {
		return 0, 0, false
	}
	data := payload[:4+hsLen]
	pos := 4

	// ClientVersion (2) + Random (32).
	if pos+34 > len(data) {
		return 0, 0, false
	}
	pos += 34

	// SessionID.
	if pos+1 > len(data) {
		return 0, 0, false
	}
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos > len(data) {
		return 0, 0, false
	}

	// CipherSuites.
	if pos+2 > len(data) {
		return 0, 0, false
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos > len(data) {
		return 0, 0, false
	}

	// CompressionMethods.
	if pos+1 > len(data) {
		return 0, 0, false
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos > len(data) {
		return 0, 0, false
	}

	// Extensions.
	if pos+2 > len(data) {
		return 0, 0, false
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(data) {
		return 0, 0, false
	}
	extEndLimit := pos + extTotal

	for pos+4 <= extEndLimit {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEndLimit {
			return 0, 0, false
		}
		if extType == tlsExtServerName {
			extStart := pos
			extEnd := pos + extLen
			if extLen < 2 {
				return 0, 0, false
			}
			listLen := int(binary.BigEndian.Uint16(data[extStart : extStart+2]))
			p := extStart + 2
			listEnd := p + listLen
			if listEnd > extEnd {
				return 0, 0, false
			}
			for p+3 <= listEnd {
				nameType := data[p]
				nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					return 0, 0, false
				}
				if nameType == tlsSNIHostNameType && nameLen > 0 {
					return p, p + nameLen, true
				}
				p += nameLen
			}
			return 0, 0, false
		}
		pos += extLen
	}
	return 0, 0, false
}

// WriteFragmentedClientHello writes a TLS ClientHello payload to conn using SNI-aware
// TLSPlaintext record fragmentation (2-3 records split across the SNI hostname) with TCP_NODELAY,
// falling back safely to multi-segment TCP splitting if p is already fragmented or lacks SNI.
// Returns (len(p), nil) on full success to honor the io.Writer contract.
func WriteFragmentedClientHello(conn net.Conn, p []byte) (int, error) {
	if len(p) <= 6 {
		return conn.Write(p)
	}
	isTCP := false
	if tc, ok := conn.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(true)
		isTCP = true
	}

	if records := SplitTLSClientHelloAtSNI(p); len(records) >= 2 {
		for i, rec := range records {
			n, err := conn.Write(rec)
			if err != nil {
				return 0, err
			}
			if n < len(rec) {
				return 0, io.ErrShortWrite
			}
			if isTCP && i+1 < len(records) {
				time.Sleep(time.Millisecond)
			}
		}
		return len(p), nil
	}

	// Safe fallback: multi-segment TCP write splitting (2-3 segments) preserving exact wire bytes.
	var rb [1]byte
	_, _ = rand.Read(rb[:])
	cut1 := 5 + int(rb[0])%16 // [5, 20]
	if cut1 >= len(p) {
		cut1 = len(p) / 2
	}
	if cut1 < 1 {
		cut1 = 1
	}
	var segs [][]byte
	if len(p)-cut1 >= 16 {
		cut2 := cut1 + (len(p)-cut1)/2
		segs = [][]byte{p[:cut1], p[cut1:cut2], p[cut2:]}
	} else {
		segs = [][]byte{p[:cut1], p[cut1:]}
	}
	written := 0
	for i, seg := range segs {
		n, err := conn.Write(seg)
		written += n
		if err != nil {
			return written, err
		}
		if n < len(seg) {
			return written, io.ErrShortWrite
		}
		if isTCP && i+1 < len(segs) {
			time.Sleep(time.Millisecond)
		}
	}
	return written, nil
}
