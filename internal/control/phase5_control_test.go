package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/dns/localdns"
	"github.com/Codfish789/NetworkHelper-Core/internal/dns/wire"
	"github.com/Codfish789/NetworkHelper-Core/internal/hosts"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/runtime"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestPhase5ControlInterfacesOutboundConfigAndFlexibleDomainRules(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("seed hosts: %v", err)
	}

	d, err := runtime.NewDaemon(runtime.DaemonOptions{
		DataDir:   dir,
		HostsPath: hostsFile,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = d.Close(ctx)
	}()

	secret := "phase5-control-secret-0123456789abcdef"
	srv := NewServer(Options{
		Daemon:     d,
		Secret:     secret,
		RateLimits: RateLimitConfig{DisableRateLimiting: true},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cli := v1.NewClient(ts.URL, v1.WithSecret(secret), v1.WithTimeout(10*time.Second))
	defer cli.Close()
	ctx := context.Background()

	// 1. GET /api/v1/network/interfaces requires Bearer auth.
	unauthResp, err := http.Get(ts.URL + "/api/v1/network/interfaces")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/v1/network/interfaces, got resp=%v err=%v", unauthResp, err)
	}
	_ = unauthResp.Body.Close()

	// Authenticated GET /api/v1/network/interfaces succeeds and returns non-nil list + empty configured initially.
	ifResp, err := cli.ListNetworkInterfaces(ctx)
	if err != nil {
		t.Fatalf("ListNetworkInterfaces: %v", err)
	}
	if ifResp.Interfaces == nil {
		t.Fatal("expected non-nil Interfaces slice in NetworkInterfacesResponse")
	}
	if ifResp.Configured != "" {
		t.Fatalf("expected initial Configured='', got %q", ifResp.Configured)
	}

	// 2. PATCH /api/v1/config outboundInterface validation, persistence (even for offline NIC), and clearing.
	offlineNIC := "  Ethernet Offline 2  "
	cfgResp, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		OutboundInterface: &offlineNIC,
	})
	if err != nil {
		t.Fatalf("PatchConfig valid outboundInterface failed: %v", err)
	}
	if cfgResp.Config.OutboundInterface != "Ethernet Offline 2" {
		t.Fatalf("expected trimmed outboundInterface='Ethernet Offline 2', got %q", cfgResp.Config.OutboundInterface)
	}
	ifResp2, err := cli.ListNetworkInterfaces(ctx)
	if err != nil || ifResp2.Configured != "Ethernet Offline 2" {
		t.Fatalf("expected ListNetworkInterfaces Configured='Ethernet Offline 2', got %+v err=%v", ifResp2, err)
	}

	// Reject malformed outboundInterface strings with 400 VALIDATION_FAILED.
	for _, bad := range []string{
		strings.Repeat("x", netguard.MaxOutboundInterfaceNameLen+1),
		"eth0/1",
		`eth0\1`,
		"eth0\n",
		"eth0\r",
		"eth0\t",
		"eth0\x00",
	} {
		b := bad
		_, perr := cli.PatchConfig(ctx, v1.ConfigPatchRequest{OutboundInterface: &b})
		var apiErr *v1.APIError
		if !errors.As(perr, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
			t.Fatalf("expected VALIDATION_FAILED for outboundInterface %q, got %v", bad, perr)
		}
	}

	// Clearing outboundInterface with "" restores default OS routing.
	clearNIC := ""
	cfgResp3, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		OutboundInterface: &clearNIC,
	})
	if err != nil || cfgResp3.Config.OutboundInterface != "" {
		t.Fatalf("expected cleared outboundInterface='', got %q err=%v", cfgResp3.Config.OutboundInterface, err)
	}
	ifResp3, err := cli.ListNetworkInterfaces(ctx)
	if err != nil || ifResp3.Configured != "" {
		t.Fatalf("expected cleared Configured='', got %+v err=%v", ifResp3, err)
	}

	// 3. Rule CRUD with mid-wildcard globs and RE2 regexes + excludeDomains.
	globRegexRule := v1.Rule{
		ID:      "phase5-flexible-rule",
		Name:    "Phase 5 Flexible Rule",
		Group:   "Custom",
		Enabled: true,
		Domains: []string{
			"cdn-*.phase5.example.test",
			"img-*-v2.phase5.example.test",
			`re:^edge-[0-9]+\.phase5\.example\.test$`,
		},
		ResolveDomains: []string{"cdn-1.phase5.example.test"},
		ExcludeDomains: []string{
			"cdn-admin.phase5.example.test",
			`re:^edge-99\.phase5\.example\.test$`,
		},
		Mode: "sni_guard",
	}
	if _, err := cli.UpsertRule(ctx, globRegexRule); err != nil {
		t.Fatalf("UpsertRule with glob + regex failed: %v", err)
	}

	// Patch rule domains & excludeDomains with new glob & regex.
	patchedDoms := []string{
		"s*.phase5.example.test",
		"cdn-*.phase5.example.test",
		`re:^edge-[0-9]+\.phase5\.example\.test$`,
	}
	patchedEx := []string{
		"cdn-admin-*.phase5.example.test",
		`re:^edge-99\.phase5\.example\.test$`,
	}
	if _, err := cli.PatchRule(ctx, globRegexRule.ID, v1.RulePatch{
		Domains:        &patchedDoms,
		ExcludeDomains: &patchedEx,
	}); err != nil {
		t.Fatalf("PatchRule with glob + regex failed: %v", err)
	}

	// Reject invalid glob & regex patterns in rule domains and excludeDomains.
	for _, badPat := range []string{
		"*",
		"*.com",
		"cdn-*.com",
		"**.example.com",
		"a.*.b.*.c.*.d.*.example.com",
		"re:.*",
		"re:.+",
		"re:[unclosed",
		"re:^" + strings.Repeat("a", netguard.MaxRegexPatternLen) + "$",
	} {
		badRule := v1.Rule{
			ID:      "phase5-bad-rule",
			Name:    "Bad Rule",
			Group:   "Custom",
			Enabled: true,
			Domains: []string{badPat},
		}
		_, uerr := cli.UpsertRule(ctx, badRule)
		var apiErr *v1.APIError
		if !errors.As(uerr, &apiErr) || apiErr.Code != v1.ErrCodeValidationFailed {
			t.Fatalf("expected VALIDATION_FAILED for rule domain %q, got %v", badPat, uerr)
		}
	}

	// ResolveDomains and CustomSNI must remain strictly exact hostnames (reject globs & regexes).
	for _, badExact := range []string{"cdn-*.example.com", `re:^cdn-[0-9]+\.example\.com$`} {
		r1 := v1.Rule{
			ID:             "phase5-bad-resolve",
			Name:           "Bad Resolve",
			Group:          "Custom",
			Enabled:        true,
			Domains:        []string{"cdn-*.example.com"},
			ResolveDomains: []string{badExact},
		}
		if _, uerr := cli.UpsertRule(ctx, r1); uerr == nil {
			t.Fatalf("expected resolveDomains=%q to be rejected", badExact)
		}
		r2 := v1.Rule{
			ID:        "phase5-bad-sni",
			Name:      "Bad SNI",
			Group:     "Custom",
			Enabled:   true,
			Domains:   []string{"cdn-*.example.com"},
			CustomSNI: badExact,
		}
		if _, uerr := cli.UpsertRule(ctx, r2); uerr == nil {
			t.Fatalf("expected customSni=%q to be rejected", badExact)
		}
	}

	// 4. Verify localdns + HTTPS/SVCB QUIC suppression + proxy allowlist honor globs, regexes, and excludeDomains,
	// while hosts.ReplaceManagedBlock strictly skips non-exact patterns!
	listenZero := "127.0.0.1:0"
	httpOff := "off"
	passthrough := "passthrough"
	off := false
	if _, err := cli.PatchConfig(ctx, v1.ConfigPatchRequest{
		Hosts:           &v1.HostsPatch{FlushDNS: &off, Backup: &off},
		ProxyListen:     &listenZero,
		ProxyHTTPListen: &httpOff,
		ProxySNIMode:    &passthrough,
	}); err != nil {
		t.Fatalf("PatchConfig proxy: %v", err)
	}
	if _, err := cli.ProxyStart(ctx); err != nil {
		t.Fatalf("ProxyStart: %v", err)
	}

	// Starting a listener must not activate DNS routing by itself.
	if ips, ok := d.LookupLocalDNS("shared.phase5.example.test"); ok {
		t.Fatalf("unexpected DNS mapping before apply: %v", ips)
	}
	applied, err := d.DirectApply(ctx, v1.ProbeJobRequest{RuleIDs: []string{globRegexRule.ID}}, nil)
	if err != nil || applied.EntryCount != 0 || applied.DynamicEntryCount != len(patchedDoms) {
		t.Fatalf("apply dynamic rules: %+v, %v", applied, err)
	}
	// LookupLocalDNS should match glob & regex domains and reject excluded domains.
	for _, yes := range []string{"shared.phase5.example.test", "cdn-42.phase5.example.test", "edge-7.phase5.example.test"} {
		addrs, matched := d.LookupLocalDNS(yes)
		if !matched || len(addrs) == 0 || !addrs[0].IsLoopback() {
			t.Fatalf("LookupLocalDNS(%q) = (%v, %v), want loopback match", yes, addrs, matched)
		}
	}
	for _, no := range []string{"cdn-admin-1.phase5.example.test", "edge-99.phase5.example.test", "other.phase5.example.test"} {
		if addrs, matched := d.LookupLocalDNS(no); matched {
			t.Fatalf("LookupLocalDNS(%q) unexpectedly matched: %v", no, addrs)
		}
	}

	// Wire-level localdns test verifying A response + HTTPS(65) QUIC suppression for glob/regex rules.
	dnsSrv := localdns.NewServer(localdns.Options{Lookup: d.LookupLocalDNS})
	if err := dnsSrv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("localdns Start: %v", err)
	}
	defer dnsSrv.Stop()
	dnsAddr := dnsSrv.Status(v1.DNSServerConfig{Enabled: true}).Listen

	sendUDP := func(name string, qtype uint16, txID uint16) []byte {
		t.Helper()
		pkt, qerr := wire.BuildQuery(txID, name, qtype)
		if qerr != nil {
			t.Fatalf("BuildQuery(%s): %v", name, qerr)
		}
		conn, derr := net.DialTimeout("udp", dnsAddr, time.Second)
		if derr != nil {
			t.Fatalf("dial udp: %v", derr)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, werr := conn.Write(pkt); werr != nil {
			t.Fatalf("write udp: %v", werr)
		}
		buf := make([]byte, 4096)
		n, rerr := conn.Read(buf)
		if rerr != nil {
			t.Fatalf("read udp: %v", rerr)
		}
		return buf[:n]
	}

	// A query for regex-matched host -> 127.0.0.1.
	aRaw := sendUDP("edge-7.phase5.example.test", wire.TypeA, 0x5501)
	aResp, err := wire.ParseResponse(aRaw, 0x5501)
	if err != nil || len(aResp.Answers) != 1 || aResp.Answers[0].Addr.String() != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 for regex-matched host, got %+v err=%v", aResp, err)
	}
	// HTTPS(65) query for glob-matched host -> NOERROR/NODATA (QUIC suppressed).
	hRaw := sendUDP("cdn-42.phase5.example.test", wire.TypeHTTPS, 0x5502)
	if rcode := hRaw[3] & 0x0F; rcode != wire.RCodeNoError || binary.BigEndian.Uint16(hRaw[6:8]) != 0 {
		t.Fatalf("expected HTTPS(65) NOERROR/NODATA for glob-matched host, got rcode=%d an=%d", rcode, binary.BigEndian.Uint16(hRaw[6:8]))
	}
	// Excluded host must NOT be answered locally (no upstream resolver -> SERVFAIL).
	exRaw := sendUDP("edge-99.phase5.example.test", wire.TypeA, 0x5503)
	if rcode := exRaw[3] & 0x0F; rcode != wire.RCodeServFail {
		t.Fatalf("expected SERVFAIL (not local hit) for excluded host, got rcode=%d", rcode)
	}

	restored, err := d.RestoreHosts(ctx, false)
	if err != nil || restored.DynamicEntryCount != 0 {
		t.Fatalf("restore dynamic rules: %+v, %v", restored, err)
	}
	if ips, ok := d.LookupLocalDNS("shared.phase5.example.test"); ok {
		t.Fatalf("stale DNS mapping after restore: %v", ips)
	}
	// Hosts writer must skip globs & regexes cleanly while keeping exact domains.
	hostsOut, err := hosts.ReplaceManagedBlock([]byte("127.0.0.1 localhost\n"), "networkhelper", []v1.HostsEntry{
		{Domain: "exact.phase5.example.test", IP: "127.0.0.1", RuleID: "ok"},
		{Domain: "cdn-*.phase5.example.test", IP: "127.0.0.1", RuleID: globRegexRule.ID},
		{Domain: `re:^edge-[0-9]+\.phase5\.example\.test$`, IP: "127.0.0.1", RuleID: globRegexRule.ID},
	})
	if err != nil {
		t.Fatalf("ReplaceManagedBlock with glob/regex entries failed: %v", err)
	}
	hostsText := string(hostsOut)
	if !strings.Contains(hostsText, "exact.phase5.example.test") ||
		strings.Contains(hostsText, "cdn-*") ||
		strings.Contains(hostsText, "re:^edge-") {
		t.Fatalf("hosts output leaked dynamic pattern or missed exact domain:\n%s", hostsText)
	}
}
