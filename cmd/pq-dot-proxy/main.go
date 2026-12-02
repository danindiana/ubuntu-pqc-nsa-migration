package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type upstream struct {
	addr   string
	sni    string
	tlsCfg *tls.Config
	mu     sync.Mutex
	pool   []*tls.Conn
}

func newUpstream(addr, sni string) *upstream {
	return &upstream{
		addr: addr,
		sni:  sni,
		tlsCfg: &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{
				tls.X25519MLKEM768,
				tls.X25519,
				tls.CurveP384,
			},
		},
	}
}

func (u *upstream) getConn() (*tls.Conn, bool, error) {
	u.mu.Lock()
	if n := len(u.pool); n > 0 {
		c := u.pool[n-1]
		u.pool = u.pool[:n-1]
		u.mu.Unlock()
		return c, true, nil
	}
	u.mu.Unlock()

	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", u.addr, u.tlsCfg)
	if err != nil {
		return nil, false, err
	}
	return c, false, nil
}

func (u *upstream) putConn(c *tls.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.pool) >= 8 {
		_ = c.Close()
		return
	}
	u.pool = append(u.pool, c)
}

func (u *upstream) exchange(query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, errors.New("invalid dns query size")
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)

	for attempt := 0; attempt < 2; attempt++ {
		c, reused, err := u.getConn()
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := c.Write(frame); err != nil {
			_ = c.Close()
			if reused && attempt == 0 {
				continue
			}
			return nil, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			_ = c.Close()
			if reused && attempt == 0 {
				continue
			}
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 65535 {
			_ = c.Close()
			return nil, fmt.Errorf("invalid upstream dns response length: %d", respLen)
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(c, resp); err != nil {
			_ = c.Close()
			if reused && attempt == 0 {
				continue
			}
			return nil, err
		}
		_ = c.SetDeadline(time.Time{})
		u.putConn(c)
		return resp, nil
	}
	return nil, errors.New("upstream exchange failed")
}

type forwarder struct {
	upstreams []*upstream
}

func (f *forwarder) resolve(query []byte) ([]byte, error) {
	var lastErr error
	for _, u := range f.upstreams {
		resp, err := u.exchange(query)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func serveUDP(ctx context.Context, addr string, fwd *forwarder) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	log.Printf("[udp] listening PQ-DoT forwarder on %s", addr)

	for {
		buf := make([]byte, 4096)
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		query := buf[:n]
		go func(q []byte, dst net.Addr) {
			resp, err := fwd.resolve(q)
			if err != nil {
				log.Printf("[udp] resolve error: %v", err)
				return
			}
			_, _ = pc.WriteTo(resp, dst)
		}(query, raddr)
	}
}

func serveTCP(ctx context.Context, addr string, fwd *forwarder) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	log.Printf("[tcp] listening PQ-DoT forwarder on %s", addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if qLen < 12 || qLen > 65535 {
					return
				}
				q := make([]byte, qLen)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp, err := fwd.resolve(q)
				if err != nil {
					log.Printf("[tcp] resolve error: %v", err)
					return
				}
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				if _, err := c.Write(out); err != nil {
					return
				}
			}
		}(conn)
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.54:53", "UDP/TCP listen address")
	flag.Parse()

	fwd := &forwarder{
		upstreams: []*upstream{
			newUpstream("1.1.1.1:853", "cloudflare-dns.com"),
			newUpstream("8.8.8.8:853", "dns.google"),
			newUpstream("9.9.9.9:853", "dns.quad9.net"),
		},
	}

	probe := func(u *upstream) {
		c, _, err := u.getConn()
		if err != nil {
			log.Printf("[startup-probe] %s (%s) error: %v", u.addr, u.sni, err)
			return
		}
		st := c.ConnectionState()
		log.Printf("[startup-probe] %s (%s) TLS=%#x cipher=%s curve=%s", u.addr, u.sni, st.Version, tls.CipherSuiteName(st.CipherSuite), st.CurveID)
		u.putConn(c)
	}
	probe(fwd.upstreams[0])
	probe(fwd.upstreams[1])

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := serveUDP(ctx, *listenAddr, fwd); err != nil {
			errCh <- err
			cancel()
		}
	}()
	go func() {
		defer wg.Done()
		if err := serveTCP(ctx, *listenAddr, fwd); err != nil {
			errCh <- err
			cancel()
		}
	}()
	wg.Wait()
	select {
	case err := <-errCh:
		log.Fatal(err)
	default:
	}
}
