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
	TypeNS            uint16 = 2
	TypeCNAME         uint16 = 5
	TypeSOA           uint16 = 6
	TypePTR           uint16 = 12
	TypeMX            uint16 = 15
	TypeTXT           uint16 = 16
	TypeAAAA          uint16 = 28
	TypeSRV           uint16 = 33
	TypeOPT           uint16 = 41
	TypeSVCB          uint16 = 64
	TypeHTTPS         uint16 = 65
	TypeCAA           uint16 = 257
	ClassIN           uint16 = 1
	EDNS0PayloadSize  uint16 = 1232
	RCodeNoError      uint8  = 0
	RCodeFormErr      uint8  = 1
	RCodeServFail     uint8  = 2
	RCodeNXDomain     uint8  = 3
	RCodeNotImp       uint8  = 4
	RCodeRefused      uint8  = 5
	headerLen                = 12
	maxPtrJumps              = 16
	maxDecodedNameLen        = 255
	maxNameLabels            = 128
	maxQDCount               = 16
	maxCNAMEHops             = 16
)

var (
	ErrMalformedPacket = errors.New("malformed DNS packet")
	ErrTxIDMismatch    = errors.New("DNS transaction ID mismatch")
	ErrNotResponse     = errors.New("DNS packet is not a response")
	ErrCompressionLoop = errors.New("DNS name compression pointer loop")
)

// Answer represents a decoded A or AAAA resource record.
type Answer struct {
	Name string
	Addr netip.Addr
	TTL  uint32
	Type uint16
}

// Query is the parsed first question of an incoming DNS query packet.
type Query struct {
	TxID           uint16
	Opcode         uint8
	RecursionDes   bool
	QuestionCount  int
	QuestionName   string
	QuestionType   uint16
	QuestionClass  uint16
	QuestionEndOff int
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

// BuildQuery constructs an RFC 1035 standard recursion-desired DNS query packet with an EDNS0 OPT record (1232B).
func BuildQuery(txID uint16, domain string, qtype uint16) ([]byte, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || len(domain) > 253 {
		return nil, fmt.Errorf("invalid DNS query domain %q", domain)
	}
	labels := strings.Split(domain, ".")
	buf := make([]byte, headerLen, headerLen+len(domain)+17)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(buf[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)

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

	// Append RFC 6891 OPT pseudo-RR (11 bytes): root name 0x00, TYPE=41, CLASS=1232, TTL=0, RDLEN=0.
	buf = append(buf, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, TypeOPT)
	buf = binary.BigEndian.AppendUint16(buf, EDNS0PayloadSize)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	return buf, nil
}

// ParseQuery decodes an incoming RFC 1035 DNS query packet's header and first question.
func ParseQuery(pkt []byte) (Query, error) {
	if len(pkt) < headerLen {
		return Query{}, fmt.Errorf("%w: length %d < %d", ErrMalformedPacket, len(pkt), headerLen)
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 != 0 {
		return Query{}, fmt.Errorf("%w: packet is a response, not a query", ErrMalformedPacket)
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qdCount == 0 || qdCount > maxQDCount {
		return Query{}, fmt.Errorf("%w: invalid question count %d", ErrMalformedPacket, qdCount)
	}
	qname, next, err := decodeName(pkt, headerLen)
	if err != nil {
		return Query{}, err
	}
	if next+4 > len(pkt) {
		return Query{}, fmt.Errorf("%w: truncated question section", ErrMalformedPacket)
	}
	return Query{
		TxID:           binary.BigEndian.Uint16(pkt[0:2]),
		Opcode:         uint8((flags >> 11) & 0x0F),
		RecursionDes:   flags&0x0100 != 0,
		QuestionCount:  qdCount,
		QuestionName:   qname,
		QuestionType:   binary.BigEndian.Uint16(pkt[next : next+2]),
		QuestionClass:  binary.BigEndian.Uint16(pkt[next+2 : next+4]),
		QuestionEndOff: next + 4,
	}, nil
}

// BuildResponse constructs a DNS response echoing the query's first question and encoding A/AAAA answers.
func BuildResponse(req []byte, q Query, rcode uint8, addrs []netip.Addr, ttl uint32) []byte {
	qEnd := q.QuestionEndOff
	if qEnd < headerLen || qEnd > len(req) {
		qEnd = headerLen
	}
	qSection := req[headerLen:qEnd]
	buf := make([]byte, headerLen, qEnd+len(addrs)*28)
	binary.BigEndian.PutUint16(buf[0:2], q.TxID)
	var flags uint16 = 0x8080 // QR=1, RA=1
	flags |= uint16(q.Opcode&0x0F) << 11
	if q.RecursionDes {
		flags |= 0x0100
	}
	flags |= uint16(rcode & 0x0F)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	if len(qSection) > 0 {
		binary.BigEndian.PutUint16(buf[4:6], 1)
		buf = append(buf, qSection...)
	}
	anCount := uint16(0)
	for _, rawAddr := range addrs {
		addr := rawAddr.Unmap()
		if addr.Is4() && q.QuestionType == TypeA {
			b := addr.As4()
			buf = append(buf, 0xC0, 0x0C) // pointer to question name at offset 12
			buf = binary.BigEndian.AppendUint16(buf, TypeA)
			buf = binary.BigEndian.AppendUint16(buf, ClassIN)
			buf = binary.BigEndian.AppendUint32(buf, ttl)
			buf = binary.BigEndian.AppendUint16(buf, 4)
			buf = append(buf, b[:]...)
			anCount++
		} else if addr.Is6() && q.QuestionType == TypeAAAA {
			b := addr.As16()
			buf = append(buf, 0xC0, 0x0C)
			buf = binary.BigEndian.AppendUint16(buf, TypeAAAA)
			buf = binary.BigEndian.AppendUint16(buf, ClassIN)
			buf = binary.BigEndian.AppendUint32(buf, ttl)
			buf = binary.BigEndian.AppendUint16(buf, 16)
			buf = append(buf, b[:]...)
			anCount++
		}
	}
	binary.BigEndian.PutUint16(buf[6:8], anCount)
	return buf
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

	var rawAnswers []Answer
	var cnames map[string]string
	for i := 0; i < anCount; i++ {
		owner, next, err := decodeName(pkt, offset)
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
			case TypeCNAME:
				target, targetEnd, cerr := decodeName(pkt, rdataStart)
				if cerr == nil && targetEnd <= rdataEnd && owner != "" && target != "" {
					if cnames == nil {
						cnames = make(map[string]string, 4)
					}
					if _, exists := cnames[owner]; !exists {
						cnames[owner] = target
					}
				}
			case TypeA:
				if rdLen == 4 {
					var b [4]byte
					copy(b[:], pkt[rdataStart:rdataEnd])
					rawAnswers = append(rawAnswers, Answer{
						Name: owner,
						Addr: netip.AddrFrom4(b),
						TTL:  ttl,
						Type: TypeA,
					})
				}
			case TypeAAAA:
				if rdLen == 16 {
					var b [16]byte
					copy(b[:], pkt[rdataStart:rdataEnd])
					rawAnswers = append(rawAnswers, Answer{
						Name: owner,
						Addr: netip.AddrFrom16(b),
						TTL:  ttl,
						Type: TypeAAAA,
					})
				}
			}
		}
		offset = rdataEnd
	}
	if resp.QuestionName == "" {
		resp.Answers = rawAnswers
		return resp, nil
	}
	allowed := make(map[string]bool, len(cnames)+1)
	cur := resp.QuestionName
	for hop := 0; hop <= maxCNAMEHops && cur != ""; hop++ {
		if allowed[cur] {
			break
		}
		allowed[cur] = true
		nextName, ok := cnames[cur]
		if !ok {
			break
		}
		cur = nextName
	}
	for _, a := range rawAnswers {
		if allowed[a.Name] {
			resp.Answers = append(resp.Answers, a)
		}
	}
	return resp, nil
}

const (
	svcbParamKeyECH       uint16 = 5 // RFC 9460 §14.3.2 SvcParamKey "ech"
	maxECHConfigListBytes        = 16384
)

// ParseHTTPSRecordECH parses an RFC 1035 DNS response packet and extracts the raw RFC 9460
// SvcParam key 5 ("ech") value bytes and record TTL from IN HTTPS (Type 65) answer RRs.
// When multiple ServiceMode HTTPS records carry ECH configs, the lowest SvcPriority wins.
// Returns (nil, 0, nil) if the response is valid NOERROR but contains no ECH SvcParam.
func ParseHTTPSRecordECH(resp []byte) (echConfigList []byte, ttl uint32, err error) {
	if len(resp) < headerLen {
		return nil, 0, fmt.Errorf("%w: length %d < %d", ErrMalformedPacket, len(resp), headerLen)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, ErrNotResponse
	}
	rcode := uint8(flags & 0x000F)
	if rcode != RCodeNoError {
		return nil, 0, fmt.Errorf("DNS RCODE %d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if qdCount > maxQDCount {
		return nil, 0, fmt.Errorf("%w: question count %d exceeds limit %d", ErrMalformedPacket, qdCount, maxQDCount)
	}

	offset := headerLen
	for i := 0; i < qdCount; i++ {
		next, serr := skipName(resp, offset)
		if serr != nil {
			return nil, 0, serr
		}
		if next+4 > len(resp) {
			return nil, 0, fmt.Errorf("%w: truncated question section", ErrMalformedPacket)
		}
		offset = next + 4
	}

	var (
		found    bool
		bestPrio uint16
		bestECH  []byte
		bestTTL  uint32
	)
	for i := 0; i < anCount; i++ {
		next, serr := skipName(resp, offset)
		if serr != nil {
			return nil, 0, serr
		}
		if next+10 > len(resp) {
			return nil, 0, fmt.Errorf("%w: truncated answer header", ErrMalformedPacket)
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		rrClass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(resp) {
			return nil, 0, fmt.Errorf("%w: truncated answer rdata", ErrMalformedPacket)
		}
		if rrClass == ClassIN && rrType == TypeHTTPS {
			prio, ech, perr := parseHTTPSRDataECH(resp[rdataStart:rdataEnd])
			if perr != nil {
				return nil, 0, perr
			}
			if len(ech) > 0 && (!found || prio < bestPrio) {
				found = true
				bestPrio = prio
				bestECH = ech
				bestTTL = rrTTL
			}
		}
		offset = rdataEnd
	}
	if !found {
		return nil, 0, nil
	}
	return bestECH, bestTTL, nil
}

// HasHTTPSRecordECH inspects a raw RFC 1035 DNS response packet for an IN HTTPS (Type 65)
// answer record containing a non-empty RFC 9460 SvcParam key 5 (ech) payload.
func HasHTTPSRecordECH(pkt []byte, expectedTxID uint16) bool {
	if len(pkt) < headerLen {
		return false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return false
	}
	ech, _, err := ParseHTTPSRecordECH(pkt)
	return err == nil && len(ech) > 0
}

func parseHTTPSRDataECH(rdata []byte) (uint16, []byte, error) {
	// RFC 9460 §2.2: SvcPriority (2 bytes) + TargetName (uncompressed DNS name) + SvcParams.
	if len(rdata) < 3 {
		return 0, nil, fmt.Errorf("%w: HTTPS rdata too short (%d bytes)", ErrMalformedPacket, len(rdata))
	}
	prio := binary.BigEndian.Uint16(rdata[0:2])
	pos := 2
	totalWireBytes := 0
	labelCount := 0
	// Parse uncompressed TargetName wire labels (RFC 9460 §2.2 forbids compression pointers).
	for {
		if pos >= len(rdata) {
			return 0, nil, fmt.Errorf("%w: truncated HTTPS TargetName", ErrMalformedPacket)
		}
		lblLen := int(rdata[pos])
		if lblLen == 0 {
			totalWireBytes++
			if totalWireBytes > maxDecodedNameLen {
				return 0, nil, fmt.Errorf("%w: HTTPS TargetName exceeds %d octets", ErrMalformedPacket, maxDecodedNameLen)
			}
			pos++
			break
		}
		if lblLen&0xC0 != 0 {
			return 0, nil, fmt.Errorf("%w: compression pointer forbidden in HTTPS TargetName", ErrMalformedPacket)
		}
		totalWireBytes += 1 + lblLen
		labelCount++
		if totalWireBytes > maxDecodedNameLen || labelCount > maxNameLabels {
			return 0, nil, fmt.Errorf("%w: HTTPS TargetName exceeds RFC 1035 limits", ErrMalformedPacket)
		}
		pos += 1 + lblLen
		if pos > len(rdata) {
			return 0, nil, fmt.Errorf("%w: truncated HTTPS TargetName label", ErrMalformedPacket)
		}
	}
	if prio == 0 {
		// AliasMode carries no SvcParams.
		return 0, nil, nil
	}
	// Parse SvcParams sequence: uint16 key + uint16 valLen + val[valLen].
	var echOut []byte
	for pos < len(rdata) {
		if pos+4 > len(rdata) {
			return 0, nil, fmt.Errorf("%w: truncated HTTPS SvcParam header", ErrMalformedPacket)
		}
		key := binary.BigEndian.Uint16(rdata[pos : pos+2])
		valLen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
		pos += 4
		if pos+valLen > len(rdata) {
			return 0, nil, fmt.Errorf("%w: HTTPS SvcParam key %d length %d exceeds rdata bounds", ErrMalformedPacket, key, valLen)
		}
		if key == svcbParamKeyECH {
			if valLen == 0 || valLen > maxECHConfigListBytes {
				return 0, nil, fmt.Errorf("%w: invalid ECH SvcParam length %d", ErrMalformedPacket, valLen)
			}
			echOut = append([]byte(nil), rdata[pos:pos+valLen]...)
		}
		pos += valLen
	}
	return prio, echOut, nil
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
