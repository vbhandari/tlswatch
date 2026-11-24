// Command labserver runs a disposable loopback HTTPS server for TLS Watch
// labs. It serves whatever chain file it is given, so the same server can
// demonstrate a correct chain, a leaf-only misconfiguration, mTLS, and
// certificate rotation without restarting.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"github.com/vbhandari/tlswatch/internal/historyapi"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "labserver: %v\n", err)
		os.Exit(1)
	}
}

var tlsVersions = map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	generated := filepath.Join("lab", "generated")
	flags := flag.NewFlagSet("labserver", flag.ContinueOnError)
	flags.SetOutput(stderr)
	listen := flags.String("listen", "127.0.0.1:8443", "literal loopback IP:port to listen on")
	certFile := flags.String("cert", filepath.Join(generated, "server-chain.pem"), "PEM certificate chain to serve, leaf first")
	keyFile := flags.String("key", filepath.Join(generated, "server-key.pem"), "PEM private key for the leaf")
	clientCA := flags.String("client-ca", "", "PEM roots for client certificates; when set, mTLS is required")
	minTLS := flags.String("min-tls", "1.2", "minimum TLS version (1.2 or 1.3)")
	maxTLS := flags.String("max-tls", "1.3", "maximum TLS version (1.2 or 1.3)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	minVersion, ok := tlsVersions[*minTLS]
	if !ok {
		return errors.New("-min-tls must be 1.2 or 1.3")
	}
	maxVersion, ok := tlsVersions[*maxTLS]
	if !ok {
		return errors.New("-max-tls must be 1.2 or 1.3")
	}
	if minVersion > maxVersion {
		return errors.New("-min-tls must not be greater than -max-tls")
	}

	logger := log.New(stderr, "labserver: ", log.LstdFlags)
	pair, err := newKeyPair(*certFile, *keyFile, logger)
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{
		MinVersion:     minVersion,
		MaxVersion:     maxVersion,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: pair.get,
	}
	clientAuth := "not requested"
	if *clientCA != "" {
		pool, err := loadPool(*clientCA)
		if err != nil {
			return err
		}
		tlsConfig.ClientCAs = pool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		clientAuth = "required"
	}

	// Reuse the history API's rule: only a literal loopback IP is accepted.
	listener, err := historyapi.Listen(*listen)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           handler(),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          logger,
	}
	if _, err := fmt.Fprintf(stdout, "labserver listening on https://%s (TLS %s-%s, client certificate %s, serving %s)\n",
		listener.Addr(), *minTLS, *maxTLS, clientAuth, pair.describe()); err != nil {
		return errors.Join(fmt.Errorf("write server address: %w", err), listener.Close())
	}

	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ServeTLS(listener, "", "") }()
	select {
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shut down: %w", err)
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	})
	return mux
}

func loadPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read client CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("client CA file %q contains no PEM certificates", path)
	}
	return pool, nil
}

// stamp identifies one version of a file on disk.
type stamp struct {
	modTime int64
	size    int64
}

// keyPair serves a certificate and reloads it when either file changes.
// The files are checked on each handshake; a failed reload keeps the last
// good pair so a half-written rotation never takes the server down.
type keyPair struct {
	certFile, keyFile string
	logger            *log.Logger

	mu sync.Mutex
	// current is the last pair that loaded; attempted is the file state of
	// the last load attempt, so a broken pair is not retried until it changes.
	current   *tls.Certificate
	attempted [2]stamp
}

func newKeyPair(certFile, keyFile string, logger *log.Logger) (*keyPair, error) {
	k := &keyPair{certFile: certFile, keyFile: keyFile, logger: logger}
	stamps, err := k.stat()
	if err != nil {
		return nil, err
	}
	if err := k.load(stamps); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *keyPair) stat() ([2]stamp, error) {
	var stamps [2]stamp
	for i, path := range []string{k.certFile, k.keyFile} {
		info, err := os.Stat(path)
		if err != nil {
			return stamps, fmt.Errorf("stat %s: %w", path, err)
		}
		stamps[i] = stamp{modTime: info.ModTime().UnixNano(), size: info.Size()}
	}
	return stamps, nil
}

func (k *keyPair) load(stamps [2]stamp) error {
	k.attempted = stamps
	cert, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		return fmt.Errorf("load certificate and key: %w", err)
	}
	k.current = &cert
	return nil
}

func (k *keyPair) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	stamps, err := k.stat()
	switch {
	case err != nil:
		k.logger.Printf("keeping current certificate: %v", err)
	case stamps != k.attempted:
		if err := k.load(stamps); err != nil {
			k.logger.Printf("keeping current certificate: %v", err)
		} else {
			k.logger.Printf("reloaded certificate: serving %s", k.describeLocked())
		}
	}
	return k.current, nil
}

func (k *keyPair) describe() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.describeLocked()
}

func (k *keyPair) describeLocked() string {
	n := len(k.current.Certificate)
	if leaf := k.current.Leaf; leaf != nil {
		return fmt.Sprintf("%q with %d certificate(s)", leaf.Subject.String(), n)
	}
	return fmt.Sprintf("%d certificate(s)", n)
}
