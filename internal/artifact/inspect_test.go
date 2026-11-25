package artifact

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/testpki"
)

func TestExtendedKeyUsageNamesMatchProbeConvention(t *testing.T) {
	got := extendedKeyUsageNames(&x509.Certificate{
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageIPSECEndSystem},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3}},
	})
	want := []string{"server_auth", "ext_key_usage_5", "1.2.3"}
	if len(got) != len(want) {
		t.Fatalf("extended key usages = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("extended key usage %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestInspectCertificateBundleAndSeparateMatchingKey(t *testing.T) {
	ca := testpki.NewCA(t, "inspection test CA")
	leaf := ca.Localhost(time.Time{})
	bundle := append(append([]byte(nil), leaf.ChainPEM...), ca.RootPEM...)

	doc, err := InspectBytes(bundle, leaf.KeyPEM, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Valid || doc.ArtifactType != "certificate_bundle" || doc.TrustVerified ||
		doc.ChainOrdered == nil || !*doc.ChainOrdered || len(doc.Certificates) != 2 ||
		doc.KeyPairMatch == nil || !*doc.KeyPairMatch {
		t.Fatalf("inspection = %+v", doc)
	}
	if doc.Certificates[1].SubjectKeyID == "" || doc.Certificates[0].AuthorityKeyID == "" ||
		len(doc.Certificates[0].DNSNames) != 1 || doc.Certificates[0].DNSNames[0] != "localhost" ||
		len(doc.ChainLinks) != 1 || !doc.ChainLinks[0].Valid || doc.ChainLinks[0].AKISKIMatches == nil ||
		!*doc.ChainLinks[0].AKISKIMatches {
		t.Fatalf("certificate details = %+v; links = %+v", doc.Certificates[0], doc.ChainLinks)
	}
}

func TestInspectReportsChainOrderAndKeyMismatch(t *testing.T) {
	ca := testpki.NewCA(t, "inspection mismatch CA")
	leaf := ca.Localhost(time.Time{})
	otherKey := ca.Client("unrelated").KeyPEM
	wrongOrder := append(append([]byte(nil), ca.RootPEM...), leaf.CertPEM...)

	doc, err := InspectBytes(wrongOrder, otherKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Valid || doc.ChainOrdered == nil || *doc.ChainOrdered ||
		doc.KeyPairMatch == nil || *doc.KeyPairMatch || len(doc.Issues) < 2 {
		t.Fatalf("invalid bundle inspection = %+v", doc)
	}
}

func TestInspectDERAndCertificateValidity(t *testing.T) {
	ca := testpki.NewCA(t, "inspection DER CA")
	expired := ca.Issue(testpki.Options{
		CommonName: "expired", Usage: x509.ExtKeyUsageServerAuth,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour),
	})
	doc, err := InspectBytes(expired.Cert.Raw, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if doc.Valid || len(doc.Certificates) != 1 || doc.Certificates[0].ValidAtInspection ||
		doc.Certificates[0].RemainingValiditySeconds >= 0 {
		t.Fatalf("expired DER inspection = %+v", doc)
	}
}

func TestInspectConcatenatedDERCertificateBundle(t *testing.T) {
	ca := testpki.NewCA(t, "inspection DER chain CA")
	leaf := ca.Localhost(time.Time{})
	bundle := append(append([]byte(nil), leaf.Cert.Raw...), ca.Root.Raw...)
	doc, err := InspectBytes(bundle, leaf.KeyPEM, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Valid || doc.ChainOrdered == nil || !*doc.ChainOrdered ||
		len(doc.Certificates) != 2 || doc.KeyPairMatch == nil || !*doc.KeyPairMatch {
		t.Fatalf("DER bundle inspection = %+v", doc)
	}
}

func TestInspectSingleCACertificateWithoutTreatingItAsMisordered(t *testing.T) {
	ca := testpki.NewCA(t, "inspection standalone CA")
	doc, err := InspectBytes(ca.Root.Raw, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Valid || doc.ChainOrdered == nil || !*doc.ChainOrdered ||
		len(doc.Certificates) != 1 || !doc.Certificates[0].IsCA {
		t.Fatalf("standalone CA inspection = %+v", doc)
	}
}

func TestInspectCSRSignatureSANAndMatchingPrivateKey(t *testing.T) {
	ca := testpki.NewCA(t, "inspection CSR CA")
	leaf := ca.Localhost(time.Time{})
	key := leaf.TLS.PrivateKey.(crypto.Signer)
	requestDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "csr.example"}, DNSNames: []string{"csr.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	requestPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: requestDER})
	doc, err := InspectBytes(requestPEM, leaf.KeyPEM, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Valid || doc.CSR == nil || !doc.CSR.SignatureValid || doc.KeyPairMatch == nil ||
		!*doc.KeyPairMatch || len(doc.CSR.DNSNames) != 1 || doc.CSR.DNSNames[0] != "csr.example" {
		t.Fatalf("CSR inspection = %+v", doc)
	}
}

func TestInspectPrivateKeyDoesNotExposeKeyMaterial(t *testing.T) {
	ca := testpki.NewCA(t, "inspection private-key CA")
	keyPEM := ca.Client("private").KeyPEM
	doc, err := InspectBytes(keyPEM, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if doc.ArtifactType != "private_key" || doc.PrivateKey == nil ||
		strings.Contains(string(encoded), "PRIVATE KEY") ||
		strings.Contains(string(encoded), strings.TrimSpace(string(keyPEM))) {
		t.Fatalf("private-key summary exposed material: %s", encoded)
	}
}

func TestInspectRejectsMalformedAndUnsupportedPEM(t *testing.T) {
	for _, input := range [][]byte{
		[]byte("not an artifact"),
		[]byte("-----BEGIN UNKNOWN-----\nAQ==\n-----END UNKNOWN-----\n"),
	} {
		if _, err := InspectBytes(input, nil, time.Now()); err == nil {
			t.Errorf("InspectBytes(%q) unexpectedly succeeded", input)
		}
	}
}
