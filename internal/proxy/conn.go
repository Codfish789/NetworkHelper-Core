package proxy

import (
	"bufio"
	"io"
	"net"
	"sync"
	"time"
)

func bidirectionalCopy(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}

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
