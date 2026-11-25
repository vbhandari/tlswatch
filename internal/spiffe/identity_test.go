package spiffe

import (
	"strings"
	"testing"
)

func TestValidateID(t *testing.T) {
	for _, value := range []string{
		"spiffe://prod.example.org/ns/payments/sa/checkout",
		"spiffe://localhost/workload",
		"spiffe://prod_cluster.example.org/ns/payments/sa/checkout",
		"spiffe://prod.example.org/ns/payments/sa_1/checkout.v2",
		"spiffe://_example..org_/workload",
		"spiffe://127.0.0.1/workload",
	} {
		if err := ValidateID(value); err != nil {
			t.Errorf("ValidateID(%q): %v", value, err)
		}
	}
	for _, value := range []string{
		"", "https://prod.example.org/workload", "spiffe://",
		"spiffe://prod.example.org", "spiffe://prod.example.org/",
		"spiffe://prod.example.org:443/workload",
		"spiffe://prod.example.org/a/../b", "spiffe://prod.example.org/a//b",
		"spiffe://prod.example.org/a?query", "spiffe://prod.example.org/a#fragment",
		"spiffe://prod.example.org/a%2Fb",
		"spiffe://Prod.example.org/workload",
		"spiffe://prod.example.org/a/bad!segment",
		"spiffe://prod.example.org/a/ümlaut",
	} {
		if err := ValidateID(value); err == nil {
			t.Errorf("ValidateID(%q) unexpectedly succeeded", value)
		}
	}
}

func TestValidateTrustDomainSPIFFECharacterRules(t *testing.T) {
	for _, value := range []string{"_domain", "foo..bar", "-domain-", "127.0.0.1", strings.Repeat("a", 255)} {
		if err := ValidateTrustDomain(value); err != nil {
			t.Errorf("ValidateTrustDomain(%q): %v", value, err)
		}
	}
	for _, value := range []string{"", "Upper", "domain:443", "domain%2eexample", "domain@host", strings.Repeat("a", 256)} {
		if err := ValidateTrustDomain(value); err == nil {
			t.Errorf("ValidateTrustDomain(%q) unexpectedly succeeded", value)
		}
	}
}

func TestMatchExactIDAndTrustDomain(t *testing.T) {
	const first = "spiffe://prod.example.org/ns/payments/sa/checkout"
	const second = "spiffe://other.example.org/ns/payments/sa/refunds"
	uris := []string{first, second}

	if matched, ok := Match(uris, first, ""); !ok || matched != first {
		t.Errorf("exact match = %q, %t", matched, ok)
	}
	if matched, ok := Match(uris, "", "prod.example.org"); !ok || matched != first {
		t.Errorf("trust-domain match = %q, %t", matched, ok)
	}
	if _, ok := Match(uris, "", "example.org"); ok {
		t.Error("trust-domain suffix unexpectedly matched")
	}
}
