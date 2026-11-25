package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/vbhandari/tlswatch/internal/history"
	"github.com/vbhandari/tlswatch/internal/historyapi"
)

func serveRemote(ctx context.Context, args []string, stdout, stderr io.Writer) (err error) {
	flags := flag.NewFlagSet("serve-remote", flag.ContinueOnError)
	flags.SetOutput(stderr)
	db := flags.String("db", "", "existing SQLite history database (required)")
	listen := flags.String("listen", "127.0.0.1:8443", "literal IP and port")
	host := flags.String("host", "", "public DNS name or IP in server certificate (required)")
	certFile := flags.String("server-cert", "", "server certificate chain PEM (required)")
	keyFile := flags.String("server-key", "", "server private key PEM (required)")
	caFile := flags.String("client-ca", "", "trusted client CA bundle PEM (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("serve-remote: unexpected arguments %q", flags.Args())
	}
	if *db == "" || *host == "" || *certFile == "" || *keyFile == "" || *caFile == "" {
		return errors.New("serve-remote: -db, -host, -server-cert, -server-key and -client-ca are required")
	}
	bindHost, port, err := net.SplitHostPort(*listen)
	if err != nil || net.ParseIP(bindHost) == nil {
		return errors.New("serve-remote: -listen must contain a literal IP and port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return errors.New("serve-remote: listen port must be from 0 to 65535")
	}
	pair, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("load server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("server certificate is not currently valid")
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return errors.New("server certificate must include server authentication extended key usage")
	}
	if err := leaf.VerifyHostname(*host); err != nil {
		return fmt.Errorf("server certificate does not match -host: %w", err)
	}
	pair.Leaf = leaf
	ca, err := os.ReadFile(*caFile)
	if err != nil {
		return fmt.Errorf("read client CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("client CA file contains no PEM certificates")
	}
	store, err := history.OpenReadOnly(*db)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen for remote history: %w", err)
	}
	handler, err := historyapi.NewRemoteHandler(store, listener.Addr(), *host)
	if err != nil {
		return errors.Join(err, listener.Close())
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	address := net.JoinHostPort(*host, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	if _, err := fmt.Fprintf(stdout, "Remote history API listening at https://%s\n", address); err != nil {
		return errors.Join(fmt.Errorf("write server address: %w", err), listener.Close())
	}
	return historyapi.ServeRemote(ctx, listener, handler, config)
}
