// Package spiffe validates and matches SPIFFE IDs and trust domains.
package spiffe

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// ValidateID checks that value is a canonical spiffe://trust-domain/path ID.
func ValidateID(value string) error {
	_, err := parseID(value)
	return err
}

// ValidateTrustDomain checks a DNS-form SPIFFE trust domain.
func ValidateTrustDomain(domain string) error {
	if domain == "" || len(domain) > 253 || net.ParseIP(domain) != nil {
		return errors.New("must be a DNS trust domain, not an IP address")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 ||
			!isAlphaNumeric(label[0]) || !isAlphaNumeric(label[len(label)-1]) {
			return errors.New("must contain DNS labels with alphanumeric edges")
		}
		for i := 1; i < len(label)-1; i++ {
			if !isAlphaNumeric(label[i]) && label[i] != '-' {
				return errors.New("must contain only DNS label characters")
			}
		}
	}
	return nil
}

// Match returns the first matching URI SAN for exactly one configured selector.
func Match(uris []string, id, trustDomain string) (string, bool) {
	if (id == "") == (trustDomain == "") {
		return "", false
	}
	for _, value := range uris {
		parsed, err := parseID(value)
		if err != nil {
			continue
		}
		if id != "" && parsed.String() == id {
			return parsed.String(), true
		}
		if trustDomain != "" && strings.EqualFold(parsed.Hostname(), trustDomain) {
			return parsed.String(), true
		}
	}
	return "", false
}

func parseID(value string) (*url.URL, error) {
	if !strings.HasPrefix(value, "spiffe://") || strings.ContainsAny(value, "?#") {
		return nil, errors.New("must be a canonical spiffe://trust-domain/path URI")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return nil, errors.New("must be a valid SPIFFE URI")
	}
	if parsed.Scheme != "spiffe" || parsed.Opaque != "" || parsed.User != nil ||
		parsed.Host == "" || parsed.Host != parsed.Hostname() || parsed.Path == "" ||
		parsed.Path == "/" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.String() != value {
		return nil, errors.New("must be a canonical spiffe://trust-domain/path URI without a port, query, or fragment")
	}
	if err := ValidateTrustDomain(parsed.Hostname()); err != nil {
		return nil, err
	}
	for _, segment := range strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return nil, errors.New("path must contain non-empty segments other than . or ..")
		}
	}
	return parsed, nil
}

func isAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}
