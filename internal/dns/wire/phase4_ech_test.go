package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func buildTestHTTPSRecordRData(prio uint16, targetLabels []string, params [][2]any) []byte {
	var rdata []byte
	rdata = binary.BigEndian.AppendUint16(rdata, prio)
	for _, lbl := range targetLabels {
		rdata = append(rdata, byte(len(lbl)))
		rdata = append(rdata, lbl...)
	}
	rdata = append(rdata, 0) // root terminator
	for _, kv := range params {
		key := kv[0].(uint16)
		val := kv[1].([]byte)
		rdata = binary.BigEndian.AppendUint16(rdata, key)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(val)))
		rdata = append(rdata, val...)
	}
	return rdata
}

func buildTestHTTPSResponse(t *testing.T, txID uint16, domain string, rcode uint8, answers []struct {
	rrType uint16
	ttl    uint32
	rdata  []byte
}) []byte {
	t.Helper()
	q, err := BuildQuery(txID, domain, TypeHTTPS)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	pq, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	pkt := make([]byte, pq.QuestionEndOff)
	copy(pkt, q[:pq.QuestionEndOff])
	binary.BigEndian.PutUint16(pkt[2:4], 0x8180|uint16(rcode&0x0F))
	binary.BigEndian.PutUint16(pkt[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(pkt[10:12], 0)
	for _, a := range answers {
		pkt = append(pkt, 0xC0, 0x0C) // pointer to question name
		pkt = binary.BigEndian.AppendUint16(pkt, a.rrType)
		pkt = binary.BigEndian.AppendUint16(pkt, ClassIN)
		pkt = binary.BigEndian.AppendUint32(pkt, a.ttl)
		pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(a.rdata)))
		pkt = append(pkt, a.rdata...)
	}
	return pkt
}

func TestParseHTTPSRecordECHValidAndPriorityOrder(t *testing.T) {
	echPrimary := []byte{0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	echSecondary := []byte{0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0x11, 0x22}

	aliasRData := buildTestHTTPSRecordRData(0, []string{"cdn", "example", "com"}, nil)
	prio2RData := buildTestHTTPSRecordRData(2, nil, [][2]any{
		{uint16(1), []byte{0x02, 'h', '2'}},
		{uint16(5), echSecondary},
	})
	prio1RData := buildTestHTTPSRecordRData(1, nil, [][2]any{
		{uint16(1), []byte{0x02, 'h', '3', 0x02, 'h', '2'}},
		{uint16(4), []byte{1, 1, 1, 1}},
		{uint16(5), echPrimary},
	})

	resp := buildTestHTTPSResponse(t, 0x4242, "ech.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{
		{rrType: TypeHTTPS, ttl: 90, rdata: aliasRData},
		{rrType: TypeHTTPS, ttl: 600, rdata: prio2RData},
		{rrType: TypeHTTPS, ttl: 300, rdata: prio1RData},
	})

	gotECH, gotTTL, err := ParseHTTPSRecordECH(resp)
	if err != nil {
		t.Fatalf("ParseHTTPSRecordECH failed: %v", err)
	}
	if !bytes.Equal(gotECH, echPrimary) {
		t.Fatalf("expected lowest-priority (1) ECH config %x, got %x", echPrimary, gotECH)
	}
	if gotTTL != 300 {
		t.Fatalf("expected TTL 300, got %d", gotTTL)
	}
	if !HasHTTPSRecordECH(resp, 0x4242) {
		t.Fatal("expected HasHTTPSRecordECH to return true for matching TxID")
	}
	if HasHTTPSRecordECH(resp, 0x9999) {
		t.Fatal("expected HasHTTPSRecordECH to return false for mismatched TxID")
	}

	// Valid NOERROR response with HTTPS RR lacking SvcParam key 5 returns (nil, 0, nil).
	noECH := buildTestHTTPSResponse(t, 0x1111, "noech.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{
		{rrType: TypeHTTPS, ttl: 120, rdata: buildTestHTTPSRecordRData(1, nil, [][2]any{
			{uint16(1), []byte{0x02, 'h', '2'}},
		})},
	})
	echNil, ttl0, err := ParseHTTPSRecordECH(noECH)
	if err != nil || echNil != nil || ttl0 != 0 {
		t.Fatalf("expected (nil, 0, nil) for HTTPS RR without ECH, got (%x, %d, %v)", echNil, ttl0, err)
	}
}

func TestParseHTTPSRecordECHMalformedBoundsRejected(t *testing.T) {
	// 1. Short packet
	if _, _, err := ParseHTTPSRecordECH([]byte{0x01, 0x02}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for short packet, got %v", err)
	}

	// 2. Query packet (QR=0)
	q, _ := BuildQuery(0x1001, "ech.example.com", TypeHTTPS)
	if _, _, err := ParseHTTPSRecordECH(q); !errors.Is(err, ErrNotResponse) {
		t.Fatalf("expected ErrNotResponse for query packet, got %v", err)
	}

	// 3. Non-NOERROR RCODE
	nx := buildTestHTTPSResponse(t, 0x1002, "missing.example.com", RCodeNXDomain, nil)
	if _, _, err := ParseHTTPSRecordECH(nx); err == nil {
		t.Fatal("expected error for NXDOMAIN response")
	}

	// 4. Compression pointer inside HTTPS TargetName (forbidden by RFC 9460 §2.2)
	compressedTarget := []byte{0x00, 0x01, 0xC0, 0x0C}
	badPtrResp := buildTestHTTPSResponse(t, 0x1003, "badptr.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{{rrType: TypeHTTPS, ttl: 60, rdata: compressedTarget}})
	if _, _, err := ParseHTTPSRecordECH(badPtrResp); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for compressed TargetName, got %v", err)
	}

	// 5. Truncated SvcParam header (trailing 2 bytes after TargetName)
	truncParamHdr := []byte{0x00, 0x01, 0x00, 0x00, 0x05}
	badHdrResp := buildTestHTTPSResponse(t, 0x1004, "trunchdr.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{{rrType: TypeHTTPS, ttl: 60, rdata: truncParamHdr}})
	if _, _, err := ParseHTTPSRecordECH(badHdrResp); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for truncated SvcParam header, got %v", err)
	}

	// 6. SvcParam valLen exceeding RDATA bounds
	overflowParam := []byte{0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x20, 0xaa, 0xbb}
	badOverflow := buildTestHTTPSResponse(t, 0x1005, "overflow.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{{rrType: TypeHTTPS, ttl: 60, rdata: overflowParam}})
	if _, _, err := ParseHTTPSRecordECH(badOverflow); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for overflowing SvcParam length, got %v", err)
	}

	// 7. Empty ECH SvcParam value (valLen == 0)
	emptyECH := []byte{0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00}
	badEmpty := buildTestHTTPSResponse(t, 0x1006, "emptyech.example.com", RCodeNoError, []struct {
		rrType uint16
		ttl    uint32
		rdata  []byte
	}{{rrType: TypeHTTPS, ttl: 60, rdata: emptyECH}})
	if _, _, err := ParseHTTPSRecordECH(badEmpty); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for empty ECH SvcParam, got %v", err)
	}
}
