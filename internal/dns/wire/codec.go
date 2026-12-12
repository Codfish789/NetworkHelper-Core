package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	TypeA             uint16 = 1
	TypeAAAA          uint16 = 28
	ClassIN           uint16 = 1
	headerLen                = 12
	maxPtrJumps              = 16
	maxDecodedNameLen        = 255
	maxNameLabels            = 128
	maxQDCount               = 16
)

var (
	ErrMalformedPacket = errors.New("malformed DNS packet")
	ErrTxIDMismatch    = errors.New("DNS transaction ID mismatch")
	ErrNotResponse     = errors.New("DNS packet is not a response")
	ErrCompressionLoop = errors.New("DNS name compression pointer loop")
)

// Answer represents a decoded A or AAAA resource record.
type Answer struct {
	Addr netip.Addr
	TTL  uint32
	Type uint16
}

// Response is the parsed result of a DNS wire response packet.
type Response struct {
	TxID          uint16
	RCode         uint8
	Truncated     bool
	QuestionCount int
	QuestionName  string
	QuestionType  uint16
	QuestionClass uint16
	Answers       []Answer
}

// BuildQuery constructs a minimal RFC 1035 standard recursion-desired DNS query packet.
func BuildQuery(txID uint16, domain string, qtype uint16) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || len(domain) > 253 {
		return nil, fmt.Errorf("invalid DNS query domain %q", domain)
	}
	labels := strings.Split(domain, ".")
	buf := make([]byte, headerLen, headerLen+len(domain)+6)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", lbl, domain)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0) // Root terminator
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, ClassIN)
	return buf, nil
}

// ParseResponse decodes an RFC 1035 response packet, validates txID and bounds, and extracts A/AAAA records.
func ParseResponse(pkt []byte, expectedTxID uint16) (Response, error) {
	if len(pkt) < headerLen {
		return Response{}, fmt.Errorf("%w: length %d < %d", ErrMalformedPacket, len(pkt), headerLen)
	}
	txID := binary.BigEndian.Uint16(pkt[0:2])
	if txID != expectedTxID {
		return Response{}, fmt.Errorf("%w: got %d want %d", ErrTxIDMismatch, txID, expectedTxID)
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return Response{}, ErrNotResponse
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if qdCount > maxQDCount {
		return Response{}, fmt.Errorf("%w: question count %d exceeds limit %d", ErrMalformedPacket, qdCount, maxQDCount)
	}

	resp := Response{
		TxID:          txID,
		RCode:         uint8(flags & 0x000F),
		Truncated:     flags&0x0200 != 0,
		QuestionCount: qdCount,
	}

	offset := headerLen
	for i := 0; i < qdCount; i++ {
		var next int
		var err error
		if i == 0 {
			var qname string
			qname, next, err = decodeName(pkt, offset)
			if err != nil {
				return Response{}, err
			}
			if next+4 > len(pkt) {
				return Response{}, fmt.Errorf("%w: truncated question section", ErrMalformedPacket)
			}
			resp.QuestionName = qname
			resp.QuestionType = binary.BigEndian.Uint16(pkt[next : next+2])
			resp.QuestionClass = binary.BigEndian.Uint16(pkt[next+2 : next+4])
		} else {
			next, err = skipName(pkt, offset)
			if err != nil {
				return Response{}, err
			}
			if next+4 > len(pkt) {
				return Response{}, fmt.Errorf("%w: truncated question section", ErrMalformedPacket)
			}
		}
		offset = next + 4
	}

	for i := 0; i < anCount; i++ {
		next, err := skipName(pkt, offset)
		if err != nil {
			return Response{}, err
		}
		if next+10 > len(pkt) {
			return Response{}, fmt.Errorf("%w: truncated answer header", ErrMalformedPacket)
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rrClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			return Response{}, fmt.Errorf("%w: truncated answer rdata", ErrMalformedPacket)
		}
		if rrClass == ClassIN {
			switch rrType {
			case TypeA:
				if rdLen == 4 {
					var b [4]byte
					copy(b[:], pkt[rdataStart:rdataEnd])
					resp.Answers = append(resp.Answers, Answer{
						Addr: netip.AddrFrom4(b),
						TTL:  ttl,
						Type: TypeA,
					})
				}
			case TypeAAAA:
				if rdLen == 16 {
					var b [16]byte
					copy(b[:], pkt[rdataStart:rdataEnd])
					resp.Answers = append(resp.Answers, Answer{
						Addr: netip.AddrFrom16(b),
						TTL:  ttl,
						Type: TypeAAAA,
					})
				}
			}
		}
		offset = rdataEnd
	}
	return resp, nil
}

func decodeName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	nextAfter := -1
	jumps := 0
	totalWireBytes := 0
	for {
		if cur >= len(pkt) {
			return "", 0, fmt.Errorf("%w: name exceeds packet bounds", ErrMalformedPacket)
		}
		length := pkt[cur]
		if length == 0 {
			totalWireBytes++
			if totalWireBytes > maxDecodedNameLen {
				return "", 0, fmt.Errorf("%w: decoded name exceeds %d octets", ErrMalformedPacket, maxDecodedNameLen)
			}
			if nextAfter < 0 {
				nextAfter = cur + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), nextAfter, nil
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, fmt.Errorf("%w: truncated compression pointer", ErrMalformedPacket)
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if ptr < headerLen || ptr >= len(pkt) {
				return "", 0, fmt.Errorf("%w: pointer out of bounds", ErrMalformedPacket)
			}
			if ptr >= cur {
				return "", 0, ErrCompressionLoop
			}
			if nextAfter < 0 {
				nextAfter = cur + 2
			}
			jumps++
			if jumps > maxPtrJumps {
				return "", 0, ErrCompressionLoop
			}
			cur = ptr
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, fmt.Errorf("%w: reserved label flags 0x%02x", ErrMalformedPacket, length)
		}
		end := cur + 1 + int(length)
		if end > len(pkt) {
			return "", 0, fmt.Errorf("%w: label exceeds packet bounds", ErrMalformedPacket)
		}
		totalWireBytes += 1 + int(length)
		if totalWireBytes > maxDecodedNameLen || len(labels) >= maxNameLabels {
			return "", 0, fmt.Errorf("%w: decoded name exceeds RFC 1035 limits", ErrMalformedPacket)
		}
		labels = append(labels, string(pkt[cur+1:end]))
		cur = end
	}
}

func skipName(pkt []byte, offset int) (int, error) {
	totalWireBytes := 0
	labelCount := 0
	for {
		if offset >= len(pkt) {
			return 0, fmt.Errorf("%w: name exceeds packet bounds", ErrMalformedPacket)
		}
		length := pkt[offset]
		if length == 0 {
			if totalWireBytes+1 > maxDecodedNameLen {
				return 0, fmt.Errorf("%w: name exceeds %d octets", ErrMalformedPacket, maxDecodedNameLen)
			}
			return offset + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return 0, fmt.Errorf("%w: truncated compression pointer", ErrMalformedPacket)
			}
			ptr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			if ptr < headerLen || ptr >= len(pkt) {
				return 0, fmt.Errorf("%w: pointer out of bounds", ErrMalformedPacket)
			}
			if ptr >= offset {
				return 0, ErrCompressionLoop
			}
			if err := verifyPointerTarget(pkt, ptr, 1, totalWireBytes, labelCount); err != nil {
				return 0, err
			}
			return offset + 2, nil
		}
		if length&0xC0 != 0 {
			return 0, fmt.Errorf("%w: reserved label flags 0x%02x", ErrMalformedPacket, length)
		}
		totalWireBytes += 1 + int(length)
		labelCount++
		if totalWireBytes > maxDecodedNameLen || labelCount > maxNameLabels {
			return 0, fmt.Errorf("%w: name exceeds RFC 1035 limits", ErrMalformedPacket)
		}
		offset += 1 + int(length)
	}
}

func verifyPointerTarget(pkt []byte, offset int, jumps, totalWireBytes, labelCount int) error {
	for {
		if jumps > maxPtrJumps {
			return ErrCompressionLoop
		}
		if offset < headerLen || offset >= len(pkt) {
			return fmt.Errorf("%w: pointer target out of bounds", ErrMalformedPacket)
		}
		length := pkt[offset]
		if length == 0 {
			if totalWireBytes+1 > maxDecodedNameLen {
				return fmt.Errorf("%w: name exceeds %d octets", ErrMalformedPacket, maxDecodedNameLen)
			}
			return nil
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return fmt.Errorf("%w: truncated nested pointer", ErrMalformedPacket)
			}
			nextPtr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			if nextPtr < headerLen || nextPtr >= len(pkt) {
				return fmt.Errorf("%w: pointer target out of bounds", ErrMalformedPacket)
			}
			if nextPtr >= offset {
				return ErrCompressionLoop
			}
			offset = nextPtr
			jumps++
			continue
		}
		if length&0xC0 != 0 {
			return fmt.Errorf("%w: reserved label flags", ErrMalformedPacket)
		}
		totalWireBytes += 1 + int(length)
		labelCount++
		if totalWireBytes > maxDecodedNameLen || labelCount > maxNameLabels {
			return fmt.Errorf("%w: name exceeds RFC 1035 limits", ErrMalformedPacket)
		}
		offset += 1 + int(length)
	}
}
