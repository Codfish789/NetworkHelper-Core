package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

func TestForwardProxyHTTPConnectAndSOCKS5AndAllowlistAndStats(t *testing.T) {
	// Echo TCP upstream on 127.0.0.1:0 (only reachable via allowLoopbackUpstream in unit tests)
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := NewServer(ServerOptions{
		UpstreamResolver: staticUpstreamResolver{ips: []string{"127.0.0.1"}},
	})
	srv.allowLoopbackUpstream = true

	caDir := filepath.Join(t.TempDir(), "ca")
	cfg := v1.ProxyConfig{
		Enabled:       true,
		Listen:        "127.0.0.1:0",
		HTTPListen:    "off",
		ForwardListen: "127.0.0.1:0",
		SNIMode:       "passthrough",
		BlockQUIC:     true,
	}
	if err := srv.Start(cfg, caDir, []string{"allowed.example.test"}); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer srv.Stop()

	st := srv.Status()
	if st.ForwardListen == "" {
		t.Fatalf("expected non-empty ForwardListen in status: %+v", st)
	}

	// 1. HTTP CONNECT allowed domain succeeds and echoes data
	c1, err := net.DialTimeout("tcp", st.ForwardListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward HTTP CONNECT: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c1, "CONNECT allowed.example.test:%d HTTP/1.1\r\nHost: allowed.example.test:%d\r\n\r\n", echoPort, echoPort)
	br1 := bufio.NewReader(c1)
	line1, err := br1.ReadString('\n')
	if err != nil || !strings.Contains(line1, "200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", line1, err)
	}
	for {
		hdr, herr := br1.ReadString('\n')
		if herr != nil || hdr == "\r\n" {
			break
		}
	}
	_, _ = c1.Write([]byte("ping-http-connect"))
	buf := make([]byte, len("ping-http-connect"))
	if _, err := io.ReadFull(br1, buf); err != nil || string(buf) != "ping-http-connect" {
		t.Fatalf("HTTP CONNECT tunnel echo failed: got %q err=%v", string(buf), err)
	}
	_ = c1.Close()

	// 2. HTTP CONNECT non-allowlisted domain returns 403 Forbidden (fail closed)
	c2, err := net.DialTimeout("tcp", st.ForwardListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward blocked: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(c2, "CONNECT blocked.example.test:%d HTTP/1.1\r\nHost: blocked.example.test:%d\r\n\r\n", echoPort, echoPort)
	line2, _ := bufio.NewReader(c2).ReadString('\n')
	_ = c2.Close()
	if !strings.Contains(line2, "403") {
		t.Fatalf("expected 403 Forbidden for non-allowlisted host, got %q", line2)
	}

	// 3. SOCKS5 allowed domain succeeds and echoes data
	c3, err := net.DialTimeout("tcp", st.ForwardListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward SOCKS5: %v", err)
	}
	_ = c3.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c3.Write([]byte{0x05, 0x01, 0x00})
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(c3, authResp); err != nil || authResp[0] != 0x05 || authResp[1] != 0x00 {
		t.Fatalf("SOCKS5 handshake failed: %v err=%v", authResp, err)
	}
	dom := "allowed.example.test"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, []byte(dom)...)
	req = append(req, byte(echoPort>>8), byte(echoPort&0xff))
	_, _ = c3.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c3, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed: rep=%v err=%v", rep, err)
	}
	_, _ = c3.Write([]byte("ping-socks5"))
	buf3 := make([]byte, len("ping-socks5"))
	if _, err := io.ReadFull(c3, buf3); err != nil || string(buf3) != "ping-socks5" {
		t.Fatalf("SOCKS5 tunnel echo failed: got %q err=%v", string(buf3), err)
	}
	_ = c3.Close()

	// 4. SOCKS5 private IP SSRF attempt must be rejected (0x02 not allowed)
	c4, err := net.DialTimeout("tcp", st.ForwardListen, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forward SOCKS5 SSRF: %v", err)
	}
	_ = c4.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c4.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(c4, make([]byte, 2))
	// Target 169.254.169.254:80 (cloud metadata)
	_, _ = c4.Write([]byte{0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80})
	rep4 := make([]byte, 10)
	_, _ = io.ReadFull(c4, rep4)
	_ = c4.Close()
	if rep4[1] != 0x02 {
		t.Fatalf("expected SOCKS5 reply 0x02 for private metadata SSRF, got 0x%02x", rep4[1])
	}

	// 5. Verify per-domain stats recorded and can reset cleanly
	stats := srv.TrafficStats(10)
	if len(stats.Items) == 0 || stats.Items[0].Host != "allowed.example.test" || stats.Items[0].Requests < 2 {
		t.Fatalf("expected allowed.example.test in TrafficStats with >=2 requests, got %+v", stats)
	}
	srv.ResetTrafficStats()
	afterReset := srv.TrafficStats(10)
	if len(afterReset.Items) != 0 || afterReset.TotalBytesIn != 0 || afterReset.TotalBytesOut != 0 {
		t.Fatalf("expected empty stats after reset, got %+v", afterReset)
	}
}

func TestTrafficStatsBoundedEviction(t *testing.T) {
	ts := NewTrafficStats()
	for i := 0; i < maxDomainStatEntries+40; i++ {
		ts.Record(fmt.Sprintf("d%d.example.test", i), true, 10, 20, 5.0, "passthrough", "1.1.1.1", 200, "")
		ts.RecordSNIHit("passthrough")
	}
	snap := ts.Snapshot(0)
	if len(snap.Items) > maxDomainStatEntries {
		t.Fatalf("expected bounded domain stats <= %d, got %d", maxDomainStatEntries, len(snap.Items))
	}
	if snap.TotalBytesIn != int64((maxDomainStatEntries+40)*10) || snap.TotalBytesOut != int64((maxDomainStatEntries+40)*20) {
		t.Fatalf("unexpected aggregate byte totals: in=%d out=%d", snap.TotalBytesIn, snap.TotalBytesOut)
	}
	if snap.SNIHits["passthrough"] != int64(maxDomainStatEntries+40) {
		t.Fatalf("expected passthrough SNI hit count, got %+v", snap.SNIHits)
	}
}
