package hosts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"

	"github.com/Codfish789/NetworkHelper-Core/internal/catalog"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

var safeIdentifierRe = catalog.SafeIdentifierRe

// ErrMalformedMarkers indicates broken or mismatched managed block markers in hosts.
var ErrMalformedMarkers = errors.New("malformed managed hosts markers")

// Markers returns the canonical single-# start and end tags compatible with Windows, Linux, and macOS.
func Markers(tag string) (start, end string) {
	tag = sanitizeTag(tag)
	return "#" + tag + "-start", "#" + tag + "-end"
}

func sanitizeTag(tag string) string {
	tag = strings.TrimSpace(tag)
	if tag == "" || !safeIdentifierRe.MatchString(tag) {
		return "networkhelper"
	}
	return tag
}

// Digest computes a deterministic SHA-256 fingerprint of raw hosts bytes for optimistic concurrency.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ParseManaged extracts the managed entries between #<tag>-start and #<tag>-end.
func ParseManaged(raw []byte, tag string) ([]v1.HostsEntry, error) {
	content := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	startMark, endMark := Markers(tag)
	lines := splitLines(content)

	inBlock := false
	seenBlock := false
	var entries []v1.HostsEntry

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == startMark {
			if inBlock || seenBlock {
				return nil, fmt.Errorf("%w: duplicate %s marker", ErrMalformedMarkers, startMark)
			}
			inBlock = true
			seenBlock = true
			continue
		}
		if trimmed == endMark {
			if !inBlock {
				return nil, fmt.Errorf("%w: unexpected %s without %s", ErrMalformedMarkers, endMark, startMark)
			}
			inBlock = false
			continue
		}
		if !inBlock || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		ruleID := ""
		codePart := trimmed
		if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
			comment := strings.TrimSpace(trimmed[idx+1:])
			if strings.HasPrefix(comment, "rule:") {
				ruleID = strings.TrimSpace(strings.TrimPrefix(comment, "rule:"))
			}
			codePart = strings.TrimSpace(trimmed[:idx])
		}
		fields := strings.Fields(codePart)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		for _, dom := range fields[1:] {
			entries = append(entries, v1.HostsEntry{
				IP:     ip,
				Domain: strings.ToLower(strings.TrimSuffix(dom, ".")),
				RuleID: ruleID,
			})
		}
	}
	if inBlock {
		return nil, fmt.Errorf("%w: unclosed %s marker", ErrMalformedMarkers, startMark)
	}
	return entries, nil
}

// ReplaceManagedBlock updates or removes the managed section while preserving UTF-8 BOM,
// original CRLF/LF line endings, and all unmanaged lines verbatim.
func ReplaceManagedBlock(raw []byte, tag string, entries []v1.HostsEntry) ([]byte, error) {
	if trimmedTag := strings.TrimSpace(tag); trimmedTag != "" && !safeIdentifierRe.MatchString(trimmedTag) {
		return nil, fmt.Errorf("invalid hosts tag %q: must match ^[A-Za-z0-9._-]{1,64}$", tag)
	}
	var exactEntries []v1.HostsEntry
	for _, e := range entries {
		if net.ParseIP(strings.TrimSpace(e.IP)) == nil {
			return nil, fmt.Errorf("invalid hosts IP %q", e.IP)
		}
		// OS hosts files cannot express wildcards, mid-wildcard globs, or regex patterns:
		// strictly skip valid dynamic patterns while rejecting malformed patterns and invalid hostnames.
		if !netguard.IsStaticExactDomain(e.Domain) {
			if err := catalog.ValidateDomain(e.Domain); err != nil {
				return nil, fmt.Errorf("invalid hosts domain %q: %w", e.Domain, err)
			}
			continue
		}
		if err := catalog.ValidateExactDomain(e.Domain); err != nil {
			return nil, fmt.Errorf("invalid hosts domain %q: %w", e.Domain, err)
		}
		if e.RuleID != "" && !safeIdentifierRe.MatchString(e.RuleID) {
			return nil, fmt.Errorf("invalid hosts ruleId %q: must match ^[A-Za-z0-9._-]{1,64}$", e.RuleID)
		}
		exactEntries = append(exactEntries, e)
	}
	entries = exactEntries

	hasBOM := strings.HasPrefix(string(raw), "\xef\xbb\xbf")
	body := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	eol := "\n"
	if strings.Contains(body, "\r\n") || (!strings.Contains(body, "\n") && runtime.GOOS == "windows") {
		eol = "\r\n"
	}

	startMark, endMark := Markers(tag)
	lines := splitLines(body)

	// Validate marker integrity before modifying anything.
	startIdx, endIdx := -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == startMark {
			if startIdx >= 0 {
				return nil, fmt.Errorf("%w: duplicate %s marker", ErrMalformedMarkers, startMark)
			}
			startIdx = i
		} else if trimmed == endMark {
			if startIdx < 0 || endIdx >= 0 {
				return nil, fmt.Errorf("%w: misplaced %s marker", ErrMalformedMarkers, endMark)
			}
			endIdx = i
		}
	}
	if startIdx >= 0 && endIdx < 0 {
		return nil, fmt.Errorf("%w: unclosed %s marker", ErrMalformedMarkers, startMark)
	}

	var kept []string
	if startIdx >= 0 {
		kept = append(kept, lines[:startIdx]...)
		if endIdx+1 < len(lines) {
			kept = append(kept, lines[endIdx+1:]...)
		}
	} else {
		kept = append(kept, lines...)
	}

	// Trim trailing empty lines so appending doesn't accumulate blank gaps.
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}

	if len(entries) > 0 {
		if len(kept) > 0 {
			kept = append(kept, "")
		}
		kept = append(kept, startMark)
		for _, e := range entries {
			line := fmt.Sprintf("%-39s %s", strings.TrimSpace(e.IP), strings.ToLower(strings.TrimSpace(e.Domain)))
			if e.RuleID != "" {
				line += " # rule:" + e.RuleID
			}
			kept = append(kept, line)
		}
		kept = append(kept, endMark)
	}

	out := strings.Join(kept, eol)
	if out != "" {
		out += eol
	}
	if hasBOM {
		out = "\xef\xbb\xbf" + out
	}
	return []byte(out), nil
}

// ComputeDiff computes deterministic domain transitions between oldEntries and newEntries.
func ComputeDiff(oldEntries, newEntries []v1.HostsEntry) ([]v1.HostsDiffEntry, v1.PlanSummary) {
	oldByKey := make(map[string]v1.HostsEntry, len(oldEntries))
	for _, e := range oldEntries {
		oldByKey[entryKey(e)] = e
	}
	newByKey := make(map[string]v1.HostsEntry, len(newEntries))
	for _, e := range newEntries {
		newByKey[entryKey(e)] = e
	}

	diff := make([]v1.HostsDiffEntry, 0, len(newEntries))
	var summary v1.PlanSummary

	for _, ne := range newEntries {
		k := entryKey(ne)
		oe, existed := oldByKey[k]
		if !existed {
			diff = append(diff, v1.HostsDiffEntry{
				Action: "add",
				Domain: ne.Domain,
				NewIP:  ne.IP,
				RuleID: ne.RuleID,
			})
			summary.Added++
		} else if oe.IP != ne.IP {
			diff = append(diff, v1.HostsDiffEntry{
				Action: "replace",
				Domain: ne.Domain,
				OldIP:  oe.IP,
				NewIP:  ne.IP,
				RuleID: ne.RuleID,
			})
			summary.Replaced++
		} else {
			diff = append(diff, v1.HostsDiffEntry{
				Action: "unchanged",
				Domain: ne.Domain,
				OldIP:  oe.IP,
				NewIP:  ne.IP,
				RuleID: ne.RuleID,
			})
			summary.Unchanged++
		}
	}
	for _, oe := range oldEntries {
		k := entryKey(oe)
		if _, kept := newByKey[k]; !kept {
			diff = append(diff, v1.HostsDiffEntry{
				Action: "remove",
				Domain: oe.Domain,
				OldIP:  oe.IP,
				RuleID: oe.RuleID,
			})
			summary.Removed++
		}
	}
	return diff, summary
}

func entryKey(e v1.HostsEntry) string {
	fam := "v4"
	if strings.Contains(e.IP, ":") {
		fam = "v6"
	}
	return strings.ToLower(e.Domain) + "|" + fam
}

// ExpandDualStackLoopback expands loopback hosts entries so every exact domain mapped to a
// loopback IP emits both loopbackIP and ::1 (deduplicated per domain+family, skipping wildcards).
func ExpandDualStackLoopback(entries []v1.HostsEntry, loopbackIP string) []v1.HostsEntry {
	lb := strings.TrimSpace(loopbackIP)
	if lb == "" {
		lb = "127.0.0.1"
	}
	seen := make(map[string]bool, len(entries)*2)
	out := make([]v1.HostsEntry, 0, len(entries)*2)
	add := func(e v1.HostsEntry) {
		dom := strings.ToLower(strings.TrimSpace(e.Domain))
		if dom == "" || !netguard.IsStaticExactDomain(dom) {
			return
		}
		k := entryKey(e)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, e)
	}
	for _, e := range entries {
		dom := strings.ToLower(strings.TrimSpace(e.Domain))
		if dom == "" || !netguard.IsStaticExactDomain(dom) {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(e.IP))
		if ip == nil || !ip.IsLoopback() {
			add(e)
			continue
		}
		add(v1.HostsEntry{Domain: e.Domain, IP: lb, RuleID: e.RuleID})
		add(v1.HostsEntry{Domain: e.Domain, IP: "::1", RuleID: e.RuleID})
	}
	return out
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
