package historyapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Listen accepts only literal loopback IP addresses. Port zero is allowed so
// callers can request an ephemeral local port.
func Listen(address string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("listen address must be an IP:port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("listen host must be a literal loopback IP address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return nil, errors.New("listen port must be from 0 to 65535")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(n)))
	if err != nil {
		return nil, fmt.Errorf("listen on loopback address: %w", err)
	}
	return listener, nil
}

// Serve runs a hardened HTTP server until the context is canceled or the
// listener fails. Cancellation triggers bounded graceful shutdown.
func Serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	if ctx == nil {
		return errors.New("server context is required")
	}
	if listener == nil {
		return errors.New("server listener is required")
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		return errors.New("history API requires a loopback TCP listener")
	}
	return serve(ctx, listener, handler)
}

// ServeRemote requires TLS 1.3 and authenticated client certificates.
func ServeRemote(ctx context.Context, listener net.Listener, handler http.Handler, config *tls.Config) error {
	if listener == nil {
		return errors.New("server listener is required")
	}
	if _, ok := listener.Addr().(*net.TCPAddr); !ok {
		return errors.New("remote history API requires a TCP listener")
	}
	if config == nil || config.MinVersion != tls.VersionTLS13 || config.MaxVersion != tls.VersionTLS13 ||
		config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil ||
		len(config.Certificates) == 0 {
		return errors.New("remote history API requires TLS 1.3, a server certificate, and verified client certificates")
	}
	return serve(ctx, tls.NewListener(listener, config.Clone()), handler)
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	if ctx == nil {
		return errors.New("server context is required")
	}
	if handler == nil {
		return errors.New("server handler is required")
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve history API: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			closeErr := server.Close()
			serveErr := <-serveErr
			return errors.Join(fmt.Errorf("shut down history API: %w", err), closeErr, normalizeServeError(serveErr))
		}
		if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve history API: %w", err)
		}
		return nil
	}
}

func normalizeServeError(err error) error {
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve history API: %w", err)
}
