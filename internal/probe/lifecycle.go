package probe

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/crypto/ocsp"
)

var (
	oidTLSFeature     = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	oidSCTList        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLReason      = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate = asn1.ObjectIdentifier{2, 5, 29, 24}
)

const maxRevocationResponse = 2 << 20

// Lifecycle contains leaf metadata and revocation evidence, not a CT proof.
type Lifecycle struct {
	OCSPServers           []string            `json:"ocsp_servers,omitempty"`
	CRLDistributionPoints []string            `json:"crl_distribution_points,omitempty"`
	MustStaple            bool                `json:"must_staple"`
	MetadataError         string              `json:"metadata_error,omitempty"`
	SCTCount              int                 `json:"sct_count"`
	SCTTimestamps         []time.Time         `json:"sct_timestamps"`
	SCTError              string              `json:"sct_error,omitempty"`
	Staple                RevocationEvidence  `json:"staple"`
	Active                *RevocationEvidence `json:"active,omitempty"`
}

// RevocationEvidence distinguishes authenticated status from missing or invalid data.
type RevocationEvidence struct {
	Source           string     `json:"source"`
	Presented        bool       `json:"presented"`
	Valid            bool       `json:"valid"`
	Status           string     `json:"status,omitempty"`
	ProducedAt       *time.Time `json:"produced_at,omitempty"`
	ThisUpdate       *time.Time `json:"this_update,omitempty"`
	NextUpdate       *time.Time `json:"next_update,omitempty"`
	RemainingSeconds *int64     `json:"remaining_seconds,omitempty"`
	Error            string     `json:"error,omitempty"`
}

func observeLifecycle(ctx context.Context, state tls.ConnectionState, mode string) *Lifecycle {
	chain := state.VerifiedChains[0]
	leaf := chain[0]
	out := &Lifecycle{
		OCSPServers:           append([]string(nil), leaf.OCSPServer...),
		CRLDistributionPoints: append([]string(nil), leaf.CRLDistributionPoints...),
		SCTTimestamps:         []time.Time{},
		Staple:                RevocationEvidence{Source: "staple"},
	}
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(oidTLSFeature):
			var features []int
			rest, err := asn1.Unmarshal(ext.Value, &features)
			if err != nil || len(rest) != 0 {
				out.MetadataError = "malformed TLS feature extension"
				continue
			}
			for _, feature := range features {
				if feature == 5 {
					out.MustStaple = true
				}
			}
		case ext.Id.Equal(oidSCTList):
			times, err := parseSCTs(ext.Value)
			if err != nil {
				out.SCTError = err.Error()
			} else {
				out.SCTTimestamps = times
				out.SCTCount = len(times)
			}
		}
	}
	if state.DidResume {
		out.Staple.Error = "staple unavailable on a resumed session"
	} else if len(state.OCSPResponse) != 0 {
		out.Staple.Presented = true
		if len(chain) < 2 {
			out.Staple.Error = "verified issuer unavailable"
		} else {
			out.Staple = inspectOCSP(state.OCSPResponse, leaf, chain[1], "staple", time.Now())
		}
	}
	if mode == "ocsp" || mode == "crl" {
		active := RevocationEvidence{Source: mode}
		switch {
		case state.DidResume:
			active.Error = "active check unavailable on a resumed session"
		case len(chain) < 2:
			active.Error = "verified issuer unavailable"
		default:
			active = fetchRevocation(ctx, mode, leaf, chain[1], state)
		}
		out.Active = &active
	}
	return out
}

func parseSCTs(extension []byte) ([]time.Time, error) {
	var list []byte
	rest, err := asn1.Unmarshal(extension, &list)
	if err != nil || len(rest) != 0 || len(list) < 4 || int(binary.BigEndian.Uint16(list)) != len(list)-2 {
		return nil, errors.New("malformed embedded SCT list")
	}
	list = list[2:]
	var timestamps []time.Time
	for len(list) > 0 {
		if len(list) < 2 {
			return nil, errors.New("malformed embedded SCT length")
		}
		n := int(binary.BigEndian.Uint16(list))
		list = list[2:]
		if n > len(list) || n < 47 {
			return nil, errors.New("malformed embedded SCT")
		}
		sct := list[:n]
		list = list[n:]
		if sct[0] != 0 {
			return nil, errors.New("unsupported embedded SCT version")
		}
		millis := binary.BigEndian.Uint64(sct[33:41])
		extLen := int(binary.BigEndian.Uint16(sct[41:43]))
		sig := 43 + extLen
		if millis > math.MaxInt64 || sig+4 > len(sct) || int(binary.BigEndian.Uint16(sct[sig+2:sig+4])) != len(sct)-sig-4 || len(sct) == sig+4 {
			return nil, errors.New("malformed embedded SCT signature")
		}
		timestamp := time.UnixMilli(int64(millis)).UTC()
		if timestamp.Year() > 9999 {
			return nil, errors.New("embedded SCT timestamp is outside JSON date range")
		}
		timestamps = append(timestamps, timestamp)
	}
	if timestamps == nil {
		timestamps = []time.Time{}
	}
	return timestamps, nil
}

// The OCSP library verifies signatures and serials but not CertID issuer hashes
// or delegated responder authorization, so validate those separately.
func inspectOCSP(data []byte, leaf, issuer *x509.Certificate, source string, now time.Time) RevocationEvidence {
	out := RevocationEvidence{Source: source, Presented: true}
	resp, err := ocsp.ParseResponseForCert(data, leaf, issuer)
	if err == nil {
		err = checkOCSPIdentity(resp, leaf, issuer, now)
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	switch resp.Status {
	case ocsp.Good:
		out.Status = "good"
	case ocsp.Revoked:
		out.Status = "revoked"
	case ocsp.Unknown:
		out.Status = "unknown"
	default:
		out.Error = "unsupported OCSP status"
		return out
	}
	out.ProducedAt = timePointer(resp.ProducedAt)
	out.ThisUpdate = timePointer(resp.ThisUpdate)
	out.NextUpdate = timePointer(resp.NextUpdate)
	if err := freshness(resp.ThisUpdate, resp.NextUpdate, now); err != nil {
		out.Error = err.Error()
		return out
	}
	if resp.ProducedAt.IsZero() || resp.ProducedAt.After(now) || resp.ProducedAt.Before(resp.ThisUpdate) {
		out.Error = "OCSP produced_at is missing, in the future, or before this_update"
		return out
	}
	out.Valid = true
	remaining := int64(resp.NextUpdate.Sub(now).Seconds())
	out.RemainingSeconds = &remaining
	return out
}

func checkOCSPIdentity(resp *ocsp.Response, leaf, issuer *x509.Certificate, now time.Time) error {
	signer := issuer
	if resp.Certificate != nil {
		signer = resp.Certificate
		if !bytes.Equal(signer.Raw, issuer.Raw) {
			if !bytes.Equal(signer.RawIssuer, issuer.RawSubject) || len(signer.UnhandledCriticalExtensions) != 0 ||
				now.Before(signer.NotBefore) || now.After(signer.NotAfter) ||
				resp.ProducedAt.Before(signer.NotBefore) || resp.ProducedAt.After(signer.NotAfter) ||
				!containsUsage(signer.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
				(signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
				return errors.New("unauthorized or expired delegated OCSP signer")
			}
		}
	}
	if len(resp.RawResponderName) > 0 {
		if !bytes.Equal(resp.RawResponderName, signer.RawSubject) {
			return errors.New("OCSP responder name does not match signer")
		}
	} else {
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}
		rest, err := asn1.Unmarshal(signer.RawSubjectPublicKeyInfo, &spki)
		if err != nil || len(rest) != 0 {
			return errors.New("invalid OCSP signer public key")
		}
		digest := sha1.Sum(spki.PublicKey.RightAlign())
		if !bytes.Equal(resp.ResponderKeyHash, digest[:]) {
			return errors.New("OCSP responder key hash does not match signer")
		}
	}
	var tbs struct {
		Raw        asn1.RawContent
		Version    int `asn1:"explicit,tag:0,optional,default:0"`
		Responder  asn1.RawValue
		ProducedAt time.Time `asn1:"generalized"`
		Responses  []struct {
			ID struct {
				HashAlgorithm pkix.AlgorithmIdentifier
				NameHash      []byte
				KeyHash       []byte
				Serial        *big.Int
			}
			Status     asn1.RawValue
			ThisUpdate time.Time        `asn1:"generalized"`
			NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
			Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
		}
		Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
	rest, err := asn1.Unmarshal(resp.TBSResponseData, &tbs)
	if err != nil || len(rest) != 0 {
		return errors.New("cannot parse OCSP certificate identity")
	}
	for _, extension := range tbs.Extensions {
		if extension.Critical {
			return fmt.Errorf("unsupported critical OCSP response extension %s", extension.Id)
		}
	}
	requestDER, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: resp.IssuerHash})
	if err != nil {
		return fmt.Errorf("construct OCSP identity: %w", err)
	}
	request, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		return fmt.Errorf("parse OCSP identity: %w", err)
	}
	matches := 0
	for _, single := range tbs.Responses {
		if single.ID.Serial != nil && single.ID.Serial.Cmp(leaf.SerialNumber) == 0 {
			matches++
			if !bytes.Equal(single.ID.NameHash, request.IssuerNameHash) || !bytes.Equal(single.ID.KeyHash, request.IssuerKeyHash) {
				return errors.New("OCSP issuer hashes do not match verified issuer")
			}
		}
	}
	if matches != 1 {
		return errors.New("OCSP response has ambiguous certificate identity")
	}
	return nil
}

func containsUsage(usages []x509.ExtKeyUsage, want x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == want {
			return true
		}
	}
	return false
}

func freshness(thisUpdate, nextUpdate, now time.Time) error {
	if thisUpdate.IsZero() || nextUpdate.IsZero() || thisUpdate.After(now) || !nextUpdate.After(now) || !nextUpdate.After(thisUpdate) {
		return errors.New("revocation response is missing validity dates, not yet valid, or expired")
	}
	return nil
}

func timePointer(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func fetchRevocation(ctx context.Context, mode string, leaf, issuer *x509.Certificate, state tls.ConnectionState) RevocationEvidence {
	out := RevocationEvidence{Source: mode}
	urls := leaf.OCSPServer
	if mode == "crl" {
		urls = leaf.CRLDistributionPoints
	}
	if len(urls) == 0 {
		out.Error = "certificate has no revocation URL"
		return out
	}
	u, err := url.Parse(urls[0])
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		out.Error = "revocation URL must be an HTTP(S) URL with a literal loopback IP and no userinfo or fragment"
		return out
	}
	method := http.MethodGet
	var body io.Reader
	if mode == "ocsp" {
		request, err := ocsp.CreateRequest(leaf, issuer, nil)
		if err != nil {
			out.Error = fmt.Sprintf("create OCSP request: %v", err)
			return out
		}
		method, body = http.MethodPost, bytes.NewReader(request)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		out.Error = fmt.Sprintf("create revocation request: %v", err)
		return out
	}
	if mode == "ocsp" {
		req.Header.Set("Content-Type", "application/ocsp-request")
	}
	roots := x509.NewCertPool()
	for _, chain := range state.VerifiedChains {
		roots.AddCert(chain[len(chain)-1])
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		out.Error = fmt.Sprintf("revocation request: %v", err)
		return out
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		out.Error = fmt.Sprintf("revocation responder returned HTTP %d", response.StatusCode)
		return out
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxRevocationResponse+1))
	if err != nil || len(data) > maxRevocationResponse {
		out.Error = "revocation response could not be read or exceeds 2 MiB"
		return out
	}
	now := time.Now()
	if mode == "ocsp" {
		return inspectOCSP(data, leaf, issuer, mode, now)
	}
	return inspectCRL(data, leaf, issuer, now)
}

func inspectCRL(data []byte, leaf, issuer *x509.Certificate, now time.Time) RevocationEvidence {
	out := RevocationEvidence{Source: "crl", Presented: true}
	list, err := x509.ParseRevocationList(data)
	if err == nil && (!bytes.Equal(list.RawIssuer, issuer.RawSubject) || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		(len(list.AuthorityKeyId) > 0 && !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId))) {
		err = errors.New("CRL issuer is not authorized")
	}
	if err == nil {
		err = list.CheckSignatureFrom(issuer)
	}
	if err != nil {
		out.Error = fmt.Sprintf("invalid CRL: %v", err)
		return out
	}
	for _, ext := range list.Extensions {
		// Reject scoped, indirect, delta and other unsupported CRLs.
		if !ext.Id.Equal(oidCRLNumber) && !ext.Id.Equal(oidAuthorityKeyID) {
			out.Error = fmt.Sprintf("unsupported CRL extension %s", ext.Id)
			return out
		}
	}
	out.ThisUpdate, out.NextUpdate = timePointer(list.ThisUpdate), timePointer(list.NextUpdate)
	if err := freshness(list.ThisUpdate, list.NextUpdate, now); err != nil {
		out.Error = err.Error()
		return out
	}
	out.Status = "good"
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical || (!ext.Id.Equal(oidCRLReason) && !ext.Id.Equal(oidInvalidityDate)) {
				out.Error = fmt.Sprintf("unsupported CRL entry extension %s", ext.Id)
				return out
			}
		}
		if entry.ReasonCode == 8 {
			out.Error = "removeFromCRL entries require a delta CRL"
			return out
		}
		if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			out.Status = "revoked"
		}
	}
	out.Valid = true
	remaining := int64(list.NextUpdate.Sub(now).Seconds())
	out.RemainingSeconds = &remaining
	return out
}
