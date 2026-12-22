package proxy

import (
	"bufio"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
)

const halfCloseDrainTimeout = 2 * time.Second

func bidirectionalCopy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		// Bound half-open peer drain so leaked sockets exit promptly once one direction ends.
		dl := time.Now().Add(halfCloseDrainTimeout)
		_ = dst.SetReadDeadline(dl)
		_ = src.SetWriteDeadline(dl)
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}

// SplitTLSClientHelloAtSNI parses a single TLSPlaintext ClientHello record, locates the SNI
// extension hostname byte range, and splits it into 2-3 valid TLSPlaintext records cutting
// directly across the SNI hostname. Returns nil when hello is not a single splittable ClientHello.
func SplitTLSClientHelloAtSNI(hello []byte) [][]byte {
	return netguard.SplitTLSClientHelloAtSNI(hello)
}

// fragmentingConn splits the very first outgoing Write (the TLS ClientHello record) using
// SNI-aware TLSPlaintext record + TCP segmentation with TCP_NODELAY (falling back safely to
// multi-segment TCP splitting if the ClientHello is already partial/fragmented or has no SNI).
type fragmentingConn struct {
	net.Conn
	mu   sync.Mutex
	done bool
}

func (f *fragmentingConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	alreadyDone := f.done
	if !alreadyDone {
		f.done = true
	}
	f.mu.Unlock()
	if alreadyDone || len(p) <= 6 {
		return f.Conn.Write(p)
	}
	return netguard.WriteFragmentedClientHello(f.Conn, p)
}

// singleConnListener hands a single accepted net.Conn to an http.Server (used for ALPN h2).
type singleConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	addr   net.Addr
	closed bool
	done   chan struct{}
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	return &singleConnListener{
		conn: c,
		addr: c.LocalAddr(),
		done: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.conn != nil {
		c := l.conn
		l.conn = nil
		l.mu.Unlock()
		return c, nil
	}
	done := l.done
	l.mu.Unlock()
	<-done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.mu.Unlock()
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// idleConn applies an idle timeout while strictly preserving any shorter explicit deadline
// set by callers (ClientHello timeout, TLS HandshakeContext, HTTP header budget, Stop drain).
type idleConn struct {
	net.Conn
	idle    time.Duration
	mu      sync.Mutex
	readDL  time.Time
	writeDL time.Time
}

func newIdleConn(c net.Conn, idle time.Duration) *idleConn {
	return &idleConn{Conn: c, idle: idle}
}

func minEffectiveDeadline(explicit time.Time, idle time.Duration) time.Time {
	idleDL := time.Now().Add(idle)
	if !explicit.IsZero() && explicit.Before(idleDL) {
		return explicit
	}
	return idleDL
}

func (i *idleConn) SetDeadline(t time.Time) error {
	i.mu.Lock()
	i.readDL = t
	i.writeDL = t
	i.mu.Unlock()
	return i.Conn.SetDeadline(t)
}

func (i *idleConn) SetReadDeadline(t time.Time) error {
	i.mu.Lock()
	i.readDL = t
	i.mu.Unlock()
	return i.Conn.SetReadDeadline(t)
}

func (i *idleConn) SetWriteDeadline(t time.Time) error {
	i.mu.Lock()
	i.writeDL = t
	i.mu.Unlock()
	return i.Conn.SetWriteDeadline(t)
}

func (i *idleConn) Read(p []byte) (int, error) {
	i.mu.Lock()
	explicit := i.readDL
	i.mu.Unlock()
	_ = i.Conn.SetReadDeadline(minEffectiveDeadline(explicit, i.idle))
	return i.Conn.Read(p)
}

func (i *idleConn) Write(p []byte) (int, error) {
	i.mu.Lock()
	explicit := i.writeDL
	i.mu.Unlock()
	_ = i.Conn.SetWriteDeadline(minEffectiveDeadline(explicit, i.idle))
	return i.Conn.Write(p)
}

func (i *idleConn) CloseWrite() error {
	if cw, ok := i.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (i *idleConn) SetNoDelay(noDelay bool) error {
	if tc, ok := i.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return tc.SetNoDelay(noDelay)
	}
	return nil
}
