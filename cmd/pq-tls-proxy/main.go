package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type certReloader struct {
	certPath string
	keyPath  string
	cert     atomic.Pointer[tls.Certificate]
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	r := &certReloader{certPath: certPath, keyPath: keyPath}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	c, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	r.cert.Store(&c)
	return nil
}

func (r *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.cert.Load(), nil
}

// formatProxyV1 formats a HAProxy PROXY protocol v1 header preserving real client IPs.
func formatProxyV1(src, dst net.Addr) string {
	srcTCP, ok1 := src.(*net.TCPAddr)
	dstTCP, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return "PROXY UNKNOWN\r\n"
	}
	srcIP, ok1 := netip.AddrFromSlice(srcTCP.IP)
	dstIP, ok2 := netip.AddrFromSlice(dstTCP.IP)
	if !ok1 || !ok2 {
		return "PROXY UNKNOWN\r\n"
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is4() && dstIP.Is4() {
		return fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", srcIP, dstIP, srcTCP.Port, dstTCP.Port)
	}
	if srcIP.Is6() && dstIP.Is6() {
		return fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcIP, dstIP, srcTCP.Port, dstTCP.Port)
	}
	return "PROXY UNKNOWN\r\n"
}

type routeConfig struct {
	name       string
	listenAddr string
	h2Backend  string
	h1Backend  string
	nextProtos []string
}

func serveRoute(ctx context.Context, rc routeConfig, reloader *certReloader) error {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP384,
		},
		NextProtos:     rc.nextProtos,
		GetCertificate: reloader.getCertificate,
	}

	rawLn, err := net.Listen("tcp", rc.listenAddr)
	if err != nil {
		return fmt.Errorf("[%s] listen %s: %w", rc.name, rc.listenAddr, err)
	}
	go func() {
		<-ctx.Done()
		_ = rawLn.Close()
	}()
	log.Printf("[%s] listening TLS 1.3 (X25519MLKEM768) on %s (ALPN=%v)", rc.name, rc.listenAddr, rc.nextProtos)

	for {
		rawConn, err := rawLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			log.Printf("[%s] accept error: %v", rc.name, err)
			continue
		}
		go handleConn(rawConn, tlsCfg, rc)
	}
}

func handleConn(rawConn net.Conn, tlsCfg *tls.Config, rc routeConfig) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	tlsConn := tls.Server(rawConn, tlsCfg)
	defer tlsConn.Close()

	hsCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		return
	}

	state := tlsConn.ConnectionState()
	backend := rc.h1Backend
	if state.NegotiatedProtocol == "h2" && rc.h2Backend != "" {
		backend = rc.h2Backend
	}

	upConn, err := net.DialTimeout("tcp", backend, 5*time.Second)
	if err != nil {
		log.Printf("[%s] backend dial %s failed: %v", rc.name, backend, err)
		return
	}
	defer upConn.Close()

	proxyHdr := formatProxyV1(rawConn.RemoteAddr(), rawConn.LocalAddr())
	if _, err := io.WriteString(upConn, proxyHdr); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, tlsConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tlsConn, upConn)
		_ = tlsConn.CloseWrite()
	}()
	wg.Wait()
}

func main() {
	certPath := flag.String("cert", "/etc/ssl/certs/server.crt", "TLS certificate path")
	keyPath := flag.String("key", "/etc/ssl/private/server.key", "TLS private key path")
	httpsListen := flag.String("https-listen", ":443", "Primary HTTPS (h2 + http/1.1) listen address")
	h2Backend := flag.String("h2-backend", "127.0.0.1:8442", "Backend for ALPN h2 (PROXY protocol)")
	h1Backend := flag.String("h1-backend", "127.0.0.1:8443", "Backend for ALPN http/1.1 (PROXY protocol)")
	streamListen := flag.String("stream-listen", ":8444", "Optional HTTP/1.1-only TLS listen address (empty to disable)")
	streamBackend := flag.String("stream-backend", "127.0.0.1:8445", "Backend for HTTP/1.1-only TLS listener (PROXY protocol)")
	flag.Parse()

	reloader, err := newCertReloader(*certPath, *keyPath)
	if err != nil {
		log.Fatalf("load TLS keypair: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			switch sig {
			case syscall.SIGHUP:
				if err := reloader.reload(); err != nil {
					log.Printf("SIGHUP cert reload failed: %v", err)
				} else {
					log.Printf("SIGHUP cert reloaded successfully")
				}
			case syscall.SIGINT, syscall.SIGTERM:
				log.Printf("received %s, shutting down", sig)
				cancel()
				return
			}
		}
	}()

	routes := []routeConfig{
		{
			name:       "https",
			listenAddr: *httpsListen,
			h2Backend:  *h2Backend,
			h1Backend:  *h1Backend,
			nextProtos: []string{"h2", "http/1.1"},
		},
	}
	if *streamListen != "" {
		routes = append(routes, routeConfig{
			name:       "stream-h1",
			listenAddr: *streamListen,
			h1Backend:  *streamBackend,
			nextProtos: []string{"http/1.1"},
		})
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(routes))
	for _, rc := range routes {
		wg.Add(1)
		go func(r routeConfig) {
			defer wg.Done()
			if err := serveRoute(ctx, r, reloader); err != nil {
				errCh <- err
				cancel()
			}
		}(rc)
	}
	wg.Wait()
	select {
	case err := <-errCh:
		log.Fatal(err)
	default:
	}
}
