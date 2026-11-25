// Package artifact inspects certificates, private keys, and certificate requests
// without opening network connections or exposing private key material.
package artifact

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	SchemaVersion = 1
	maxFileSize   = 16 << 20
)

// Document is the versioned JSON result of an offline artifact inspection.
type Document struct {
	SchemaVersion int                 `json:"schema_version"`
	ArtifactType  string              `json:"artifact_type"`
	Valid         bool                `json:"valid"`
	TrustVerified bool                `json:"trust_verified"`
	Certificates  []Certificate       `json:"certificates,omitempty"`
	ChainOrdered  *bool               `json:"chain_ordered,omitempty"`
	ChainLinks    []ChainLink         `json:"chain_links,omitempty"`
	CSR           *CertificateRequest `json:"csr,omitempty"`
	PrivateKey    *PrivateKey         `json:"private_key,omitempty"`
	KeyPairMatch  *bool               `json:"key_pair_match,omitempty"`
	Issues        []string            `json:"issues,omitempty"`
}

// Certificate is a compact offline summary of an X.509 certificate.
type Certificate struct {
	Subject                  string    `json:"subject"`
	Issuer                   string    `json:"issuer"`
	SerialNumber             string    `json:"serial_number"`
	SHA256                   string    `json:"sha256"`
	SPKISHA256               string    `json:"spki_sha256"`
	PublicKeyAlgorithm       string    `json:"public_key_algorithm"`
	PublicKeyBits            int       `json:"public_key_bits,omitempty"`
	PublicKeyCurve           string    `json:"public_key_curve,omitempty"`
	NotBefore                time.Time `json:"not_before"`
	NotAfter                 time.Time `json:"not_after"`
	RemainingValiditySeconds int64     `json:"remaining_validity_seconds"`
	ValidAtInspection        bool      `json:"valid_at_inspection"`
	DNSNames                 []string  `json:"dns_names,omitempty"`
	IPAddresses              []string  `json:"ip_addresses,omitempty"`
	EmailAddresses           []string  `json:"email_addresses,omitempty"`
	URIs                     []string  `json:"uri_sans,omitempty"`
	ExtendedKeyUsage         []string  `json:"ext_key_usage,omitempty"`
	IsCA                     bool      `json:"is_ca"`
	SubjectKeyID             string    `json:"subject_key_id,omitempty"`
	AuthorityKeyID           string    `json:"authority_key_id,omitempty"`
}

// ChainLink reports the checks between one certificate and its following issuer.
type ChainLink struct {
	ChildIndex     int   `json:"child_index"`
	IssuerIndex    int   `json:"issuer_index"`
	NameMatches    bool  `json:"name_matches"`
	AKISKIMatches  *bool `json:"aki_ski_matches,omitempty"`
	SignatureValid bool  `json:"signature_valid"`
	Valid          bool  `json:"valid"`
}

// CertificateRequest summarizes a PKCS#10 request.
type CertificateRequest struct {
	Subject            string   `json:"subject"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"`
	PublicKeyBits      int      `json:"public_key_bits,omitempty"`
	PublicKeyCurve     string   `json:"public_key_curve,omitempty"`
	DNSNames           []string `json:"dns_names,omitempty"`
	IPAddresses        []string `json:"ip_addresses,omitempty"`
	EmailAddresses     []string `json:"email_addresses,omitempty"`
	URIs               []string `json:"uri_sans,omitempty"`
	SignatureValid     bool     `json:"signature_valid"`
}

// PrivateKey contains only public-key metadata and its public SPKI fingerprint.
type PrivateKey struct {
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	PublicKeyBits      int    `json:"public_key_bits,omitempty"`
	PublicKeyCurve     string `json:"public_key_curve,omitempty"`
	SPKISHA256         string `json:"spki_sha256"`
}

type parsedArtifacts struct {
	certificates []*x509.Certificate
	request      *x509.CertificateRequest
	privateKey   crypto.Signer
}

// InspectBytes parses one PEM/DER artifact input and an optional separate key.
// The supplied time is used for deterministic validity summaries.
func InspectBytes(data, keyData []byte, now time.Time) (Document, error) {
	primary, err := parse(data)
	if err != nil {
		return Document{}, fmt.Errorf("parse artifact: %w", err)
	}
	if len(keyData) != 0 {
		if primary.privateKey != nil {
			return Document{}, errors.New("artifact contains a private key and -key was also supplied")
		}
		keyArtifacts, err := parse(keyData)
		if err != nil {
			return Document{}, fmt.Errorf("parse private key: %w", err)
		}
		if keyArtifacts.privateKey == nil || len(keyArtifacts.certificates) != 0 || keyArtifacts.request != nil {
			return Document{}, errors.New("-key file must contain only one supported private key")
		}
		primary.privateKey = keyArtifacts.privateKey
	}
	if primary.request != nil && len(primary.certificates) != 0 {
		return Document{}, errors.New("input cannot mix certificates and a certificate request")
	}
	if len(primary.certificates) == 0 && primary.request == nil && primary.privateKey == nil {
		return Document{}, errors.New("no supported certificate, private key, or PKCS#10 request found")
	}

	now = now.UTC()
	doc := Document{
		SchemaVersion: SchemaVersion,
		Valid:         true,
		TrustVerified: false,
		Issues:        []string{},
	}
	switch {
	case primary.request != nil:
		doc.ArtifactType = "csr"
		request := primary.request
		signatureValid := request.CheckSignature() == nil
		algorithm, bits, curve := publicKeySummary(request.PublicKey)
		doc.CSR = &CertificateRequest{
			Subject: request.Subject.String(), PublicKeyAlgorithm: algorithm, PublicKeyBits: bits,
			PublicKeyCurve: curve, DNSNames: append([]string(nil), request.DNSNames...),
			IPAddresses:    ipStrings(request.IPAddresses),
			EmailAddresses: append([]string(nil), request.EmailAddresses...), URIs: uriStrings(request.URIs),
			SignatureValid: signatureValid,
		}
		if !signatureValid {
			doc.addIssue("certificate request signature is invalid")
		}
		if primary.privateKey != nil {
			if err := doc.checkKeyPair(primary.privateKey, request.PublicKey); err != nil {
				return Document{}, err
			}
		}
	case len(primary.certificates) != 0:
		doc.ArtifactType = "certificate_bundle"
		doc.ChainOrdered = boolPointer(true)
		doc.Certificates = make([]Certificate, 0, len(primary.certificates))
		for _, cert := range primary.certificates {
			doc.Certificates = append(doc.Certificates, summarizeCertificate(cert, now))
			if !now.Before(cert.NotAfter) || now.Before(cert.NotBefore) {
				doc.addIssue(fmt.Sprintf("certificate %q is not currently valid", cert.Subject.String()))
			}
		}
		doc.validateChain(primary.certificates)
		if primary.privateKey != nil {
			if err := doc.checkKeyPair(primary.privateKey, primary.certificates[0].PublicKey); err != nil {
				return Document{}, err
			}
		}
	default:
		doc.ArtifactType = "private_key"
	}
	if primary.privateKey != nil {
		keyInfo, err := summarizePrivateKey(primary.privateKey)
		if err != nil {
			return Document{}, err
		}
		doc.PrivateKey = &keyInfo
	}
	doc.Valid = len(doc.Issues) == 0
	return doc, nil
}

// InspectFile reads bounded artifact and optional private-key files.
func InspectFile(path, keyPath string, now time.Time) (Document, error) {
	data, err := readBounded(path)
	if err != nil {
		return Document{}, fmt.Errorf("read artifact %q: %w", path, err)
	}
	var keyData []byte
	if keyPath != "" {
		keyData, err = readBounded(keyPath)
		if err != nil {
			return Document{}, fmt.Errorf("read private key %q: %w", keyPath, err)
		}
	}
	return InspectBytes(data, keyData, now)
}

func readBounded(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("file exceeds %d-byte inspection limit", maxFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file exceeds %d-byte inspection limit", maxFileSize)
	}
	return data, nil
}

func parse(data []byte) (parsedArtifacts, error) {
	if len(data) == 0 {
		return parsedArtifacts{}, errors.New("file is empty")
	}
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return parsePEM(data)
	}
	if certificates, err := x509.ParseCertificates(data); err == nil && len(certificates) != 0 {
		return parsedArtifacts{certificates: certificates}, nil
	}
	if request, err := x509.ParseCertificateRequest(data); err == nil {
		return parsedArtifacts{request: request}, nil
	}
	if key, err := parsePrivateKey(data); err == nil {
		return parsedArtifacts{privateKey: key}, nil
	}
	return parsedArtifacts{}, errors.New("input is not a supported PEM or DER certificate, private key, or PKCS#10 request")
}

func parsePEM(data []byte) (parsedArtifacts, error) {
	var out parsedArtifacts
	rest := data
	for len(bytes.TrimSpace(rest)) != 0 {
		trimmed := bytes.TrimLeft(rest, " \t\r\n")
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return parsedArtifacts{}, errors.New("unexpected data outside PEM blocks")
		}
		block, remaining := pem.Decode(trimmed)
		if block == nil {
			return parsedArtifacts{}, errors.New("malformed PEM block")
		}
		if x509.IsEncryptedPEMBlock(block) {
			return parsedArtifacts{}, errors.New("encrypted private keys are not supported")
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return parsedArtifacts{}, fmt.Errorf("parse certificate: %w", err)
			}
			out.certificates = append(out.certificates, cert)
		case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
			if out.request != nil {
				return parsedArtifacts{}, errors.New("input contains more than one certificate request")
			}
			request, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				return parsedArtifacts{}, fmt.Errorf("parse certificate request: %w", err)
			}
			out.request = request
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			if out.privateKey != nil {
				return parsedArtifacts{}, errors.New("input contains more than one private key")
			}
			key, err := parsePrivateKey(block.Bytes)
			if err != nil {
				return parsedArtifacts{}, fmt.Errorf("parse private key: %w", err)
			}
			out.privateKey = key
		case "ENCRYPTED PRIVATE KEY":
			return parsedArtifacts{}, errors.New("encrypted private keys are not supported")
		default:
			return parsedArtifacts{}, fmt.Errorf("unsupported PEM block %q", block.Type)
		}
		rest = remaining
	}
	if len(out.certificates) == 0 && out.request == nil && out.privateKey == nil {
		return parsedArtifacts{}, errors.New("no supported PEM blocks found")
	}
	if out.request != nil && len(out.certificates) != 0 {
		return parsedArtifacts{}, errors.New("input cannot mix certificates and a certificate request")
	}
	return out, nil
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("private key type cannot sign")
		}
		return signer, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported or malformed private key")
}

func (doc *Document) validateChain(certificates []*x509.Certificate) {
	if len(certificates) > 1 && certificates[0].IsCA {
		*doc.ChainOrdered = false
		doc.addIssue("first certificate is a CA; expected the leaf certificate first")
	}
	for i := 0; i+1 < len(certificates); i++ {
		child, issuer := certificates[i], certificates[i+1]
		nameMatches := bytes.Equal(child.RawIssuer, issuer.RawSubject)
		var akiSkiMatches *bool
		if len(child.AuthorityKeyId) != 0 && len(issuer.SubjectKeyId) != 0 {
			matches := bytes.Equal(child.AuthorityKeyId, issuer.SubjectKeyId)
			akiSkiMatches = &matches
		}
		signatureValid := child.CheckSignatureFrom(issuer) == nil
		valid := nameMatches && issuer.IsCA && signatureValid && (akiSkiMatches == nil || *akiSkiMatches)
		doc.ChainLinks = append(doc.ChainLinks, ChainLink{
			ChildIndex: i, IssuerIndex: i + 1, NameMatches: nameMatches,
			AKISKIMatches: akiSkiMatches, SignatureValid: signatureValid, Valid: valid,
		})
		if !valid {
			*doc.ChainOrdered = false
			doc.addIssue(fmt.Sprintf("certificate %d is not validly linked to issuer %d", i, i+1))
		}
	}
	for i := 1; i < len(certificates); i++ {
		if !certificates[i].IsCA {
			*doc.ChainOrdered = false
			doc.addIssue(fmt.Sprintf("certificate %d is not a CA and cannot be an issuer", i))
		}
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func (doc *Document) checkKeyPair(key crypto.Signer, certificatePublicKey any) error {
	publicKeyInfo, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return fmt.Errorf("marshal private key public component: %w", err)
	}
	expectedPublicKeyInfo, err := x509.MarshalPKIXPublicKey(certificatePublicKey)
	if err != nil {
		return fmt.Errorf("marshal certificate public component: %w", err)
	}
	matches := len(publicKeyInfo) == len(expectedPublicKeyInfo) &&
		subtle.ConstantTimeCompare(publicKeyInfo, expectedPublicKeyInfo) == 1
	doc.KeyPairMatch = &matches
	if !matches {
		doc.addIssue("private key does not match the certificate or request public key")
	}
	return nil
}

func (doc *Document) addIssue(issue string) {
	doc.Issues = append(doc.Issues, issue)
	doc.Valid = false
}

func summarizeCertificate(cert *x509.Certificate, now time.Time) Certificate {
	spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	certHash := sha256.Sum256(cert.Raw)
	algorithm, bits, curve := publicKeySummary(cert.PublicKey)
	remaining := int64(cert.NotAfter.Sub(now).Seconds())
	return Certificate{
		Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		SerialNumber: cert.SerialNumber.Text(16), SHA256: hex.EncodeToString(certHash[:]),
		SPKISHA256: hex.EncodeToString(spkiHash[:]), PublicKeyAlgorithm: algorithm,
		PublicKeyBits: bits, PublicKeyCurve: curve, NotBefore: cert.NotBefore.UTC(),
		NotAfter: cert.NotAfter.UTC(), RemainingValiditySeconds: remaining,
		ValidAtInspection: !now.Before(cert.NotBefore) && now.Before(cert.NotAfter),
		DNSNames:          append([]string(nil), cert.DNSNames...), IPAddresses: ipStrings(cert.IPAddresses),
		EmailAddresses: append([]string(nil), cert.EmailAddresses...),
		URIs:           uriStrings(cert.URIs), ExtendedKeyUsage: extendedKeyUsageNames(cert), IsCA: cert.IsCA,
		SubjectKeyID: hex.EncodeToString(cert.SubjectKeyId), AuthorityKeyID: hex.EncodeToString(cert.AuthorityKeyId),
	}
}

func summarizePrivateKey(key crypto.Signer) (PrivateKey, error) {
	publicKey := key.Public()
	algorithm, bits, curve := publicKeySummary(publicKey)
	encoded, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return PrivateKey{}, fmt.Errorf("marshal private key public component: %w", err)
	}
	hash := sha256.Sum256(encoded)
	return PrivateKey{
		PublicKeyAlgorithm: algorithm, PublicKeyBits: bits, PublicKeyCurve: curve,
		SPKISHA256: hex.EncodeToString(hash[:]),
	}, nil
}

func publicKeySummary(key any) (string, int, string) {
	switch publicKey := key.(type) {
	case *rsa.PublicKey:
		return "RSA", publicKey.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "ECDSA", publicKey.Curve.Params().BitSize, publicKey.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519", ed25519.PublicKeySize * 8, ""
	default:
		return fmt.Sprintf("%T", key), 0, ""
	}
}

func ipStrings(addresses []net.IP) []string {
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		out = append(out, address.String())
	}
	return out
}

func uriStrings(uris []*url.URL) []string {
	out := make([]string, 0, len(uris))
	for _, uri := range uris {
		out = append(out, uri.String())
	}
	return out
}

func extendedKeyUsageNames(cert *x509.Certificate) []string {
	out := make([]string, 0, len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage))
	for _, usage := range cert.ExtKeyUsage {
		out = append(out, extKeyUsageName(usage))
	}
	for _, oid := range cert.UnknownExtKeyUsage {
		out = append(out, "oid:"+oid.String())
	}
	return out
}

func extKeyUsageName(usage x509.ExtKeyUsage) string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "server_auth",
		x509.ExtKeyUsageClientAuth: "client_auth", x509.ExtKeyUsageCodeSigning: "code_signing",
		x509.ExtKeyUsageEmailProtection: "email_protection", x509.ExtKeyUsageIPSECEndSystem: "ipsec_end_system",
		x509.ExtKeyUsageIPSECTunnel: "ipsec_tunnel", x509.ExtKeyUsageIPSECUser: "ipsec_user",
		x509.ExtKeyUsageTimeStamping: "time_stamping", x509.ExtKeyUsageOCSPSigning: "ocsp_signing",
	}
	if name, ok := names[usage]; ok {
		return name
	}
	return "unknown:" + strings.TrimSpace(fmt.Sprint(int(usage)))
}
