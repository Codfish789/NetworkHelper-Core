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
	pkt := make([]byte, len(q))
	copy(pkt, q)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8180) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(pkt[6:8], 2)      // ANCOUNT=2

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
