package wire

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func TestBuildAndParseResponse(t *testing.T) {
	q, err := BuildQuery(0x1234, "store.steampowered.com", TypeA)
	if err != nil {
		t.Fatalf("BuildQuery failed: %v", err)
	}
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 {
		t.Fatalf("unexpected txid")
	}

	// Build a synthetic response with a compressed pointer (0xC00C) and an A + AAAA answer.
	if binary.BigEndian.Uint16(q[10:12]) != 1 {
		t.Fatalf("expected EDNS0 ARCOUNT=1 in BuildQuery")
	}
	pq, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("ParseQuery failed: %v", err)
	}
	pkt := make([]byte, pq.QuestionEndOff)
	copy(pkt, q[:pq.QuestionEndOff])
	binary.BigEndian.PutUint16(pkt[2:4], 0x8180) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(pkt[6:8], 2)      // ANCOUNT=2
	binary.BigEndian.PutUint16(pkt[10:12], 0)    // ARCOUNT=0

	// Answer 1: A -> 23.45.67.89, TTL=120
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = binary.BigEndian.AppendUint16(pkt, TypeA)
	pkt = binary.BigEndian.AppendUint16(pkt, ClassIN)
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, 4)
	pkt = append(pkt, 23, 45, 67, 89)

	// Answer 2: AAAA -> 2606:4700::1, TTL=90
	addr6 := netip.MustParseAddr("2606:4700::1").As16()
	pkt = append(pkt, 0xC0, 0x0C)
	pkt = binary.BigEndian.AppendUint16(pkt, TypeAAAA)
	pkt = binary.BigEndian.AppendUint16(pkt, ClassIN)
	pkt = binary.BigEndian.AppendUint32(pkt, 90)
	pkt = binary.BigEndian.AppendUint16(pkt, 16)
	pkt = append(pkt, addr6[:]...)

	resp, err := ParseResponse(pkt, 0x1234)
	if err != nil {
		t.Fatalf("ParseResponse failed: %v", err)
	}
	if len(resp.Answers) != 2 {
		t.Fatalf("expected 2 answers, got %d", len(resp.Answers))
	}
	if resp.Answers[0].Addr.String() != "23.45.67.89" || resp.Answers[0].TTL != 120 {
		t.Fatalf("unexpected A answer: %+v", resp.Answers[0])
	}
	if resp.Answers[1].Addr.String() != "2606:4700::1" || resp.Answers[1].TTL != 90 {
		t.Fatalf("unexpected AAAA answer: %+v", resp.Answers[1])
	}

	// Wrong TxID must fail.
	if _, err := ParseResponse(pkt, 0x9999); !errors.Is(err, ErrTxIDMismatch) {
		t.Fatalf("expected ErrTxIDMismatch, got %v", err)
	}

	// Compression pointer self-loop must fail.
	loopPkt := make([]byte, 14)
	binary.BigEndian.PutUint16(loopPkt[0:2], 0x1234)
	binary.BigEndian.PutUint16(loopPkt[2:4], 0x8180)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	if _, err := ParseResponse(loopPkt, 0x1234); !errors.Is(err, ErrCompressionLoop) {
		t.Fatalf("expected ErrCompressionLoop, got %v", err)
	}
}

func TestParseResponseEnforcesRFC1035LimitsAndQuestionFields(t *testing.T) {
	// 1. Verify QuestionCount, QuestionType, QuestionClass are parsed accurately.
	q, err := BuildQuery(0x2222, "api.github.com", TypeAAAA)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	respPkt := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(respPkt[2:4], 0x8180)
	parsed, err := ParseResponse(respPkt, 0x2222)
	if err != nil {
		t.Fatalf("ParseResponse: %v", err)
	}
	if parsed.QuestionCount != 1 || parsed.QuestionName != "api.github.com" || parsed.QuestionType != TypeAAAA || parsed.QuestionClass != ClassIN {
		t.Fatalf("unexpected parsed question metadata: %+v", parsed)
	}

	// 2. Reject excessive QDCOUNT (>16).
	manyQD := make([]byte, 12)
	binary.BigEndian.PutUint16(manyQD[0:2], 0x3333)
	binary.BigEndian.PutUint16(manyQD[2:4], 0x8180)
	binary.BigEndian.PutUint16(manyQD[4:6], 32)
	if _, err := ParseResponse(manyQD, 0x3333); err == nil {
		t.Fatal("expected QDCOUNT > 16 to be rejected")
	}

	// 3. Reject decoded name exceeding 255 octets (RFC 1035).
	longPkt := make([]byte, 12)
	binary.BigEndian.PutUint16(longPkt[0:2], 0x4444)
	binary.BigEndian.PutUint16(longPkt[2:4], 0x8180)
	binary.BigEndian.PutUint16(longPkt[4:6], 1)
	for i := 0; i < 5; i++ {
		longPkt = append(longPkt, 60)
		for j := 0; j < 60; j++ {
			longPkt = append(longPkt, 'a')
		}
	}
	longPkt = append(longPkt, 0, 0, 1, 0, 1)
	if _, err := ParseResponse(longPkt, 0x4444); err == nil {
		t.Fatal("expected >255-octet DNS name to be rejected")
	}

	// 4. Reject forward compression pointer.
	fwdPkt := make([]byte, 20)
	binary.BigEndian.PutUint16(fwdPkt[0:2], 0x5555)
	binary.BigEndian.PutUint16(fwdPkt[2:4], 0x8180)
	binary.BigEndian.PutUint16(fwdPkt[4:6], 1)
	fwdPkt[12] = 0xC0
	fwdPkt[13] = 0x10 // points forward to offset 16
	fwdPkt[16] = 0x00
	if _, err := ParseResponse(fwdPkt, 0x5555); !errors.Is(err, ErrCompressionLoop) {
		t.Fatalf("expected forward pointer to return ErrCompressionLoop, got %v", err)
	}

	// 5. Reject compression pointers targeting the 12-byte DNS header (ptr < headerLen) with ErrMalformedPacket.
	// 5a. Question name pointer pointing to offset 0x0002 (inside header).
	hdrQPtr := make([]byte, 18)
	binary.BigEndian.PutUint16(hdrQPtr[0:2], 0x6666)
	binary.BigEndian.PutUint16(hdrQPtr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdrQPtr[4:6], 1)
	hdrQPtr[12] = 0xC0
	hdrQPtr[13] = 0x02
	if _, err := ParseResponse(hdrQPtr, 0x6666); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected question compression pointer into DNS header to return ErrMalformedPacket, got %v", err)
	}

	// 5b. Answer name pointer pointing to offset 0x0000 (inside header).
	pq2, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("ParseQuery: %v", err)
	}
	hdrAPtr := append([]byte(nil), respPkt[:pq2.QuestionEndOff]...)
	binary.BigEndian.PutUint16(hdrAPtr[6:8], 1)   // ANCOUNT=1
	binary.BigEndian.PutUint16(hdrAPtr[10:12], 0) // ARCOUNT=0
	hdrAPtr = append(hdrAPtr, 0xC0, 0x00, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
	if _, err := ParseResponse(hdrAPtr, 0x2222); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected answer compression pointer into DNS header to return ErrMalformedPacket, got %v", err)
	}

	// 5c. Nested pointer chain inside verifyPointerTarget targeting DNS header (ptr < headerLen).
	nestedBuf := make([]byte, 24)
	nestedBuf[14] = 1
	nestedBuf[15] = 'a'
	nestedBuf[16] = 0xC0
	nestedBuf[17] = 0x04 // nested pointer into 12-byte header
	if err := verifyPointerTarget(nestedBuf, 14, 1, 0, 0); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected verifyPointerTarget to reject nested header pointer with ErrMalformedPacket, got %v", err)
	}
	if err := verifyPointerTarget(nestedBuf, 4, 1, 0, 0); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected verifyPointerTarget to reject direct header offset with ErrMalformedPacket, got %v", err)
	}
}
