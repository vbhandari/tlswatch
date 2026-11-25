// Package reportdiff compares endpoint results from two TLS Watch snapshots.
package reportdiff

import (
	"fmt"
	"sort"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
	"github.com/vbhandari/tlswatch/internal/report"
)

const SchemaVersion = 1

const (
	Regression          = "regression"
	Recovery            = "recovery"
	CertificateRotation = "certificate_rotation"
	TLSParameterShift   = "tls_parameter_shift"
	EndpointAdded       = "endpoint_added"
	EndpointRemoved     = "endpoint_removed"
	ReplicaAdded        = "replica_added"
	ReplicaRemoved      = "replica_removed"
)

// Document is the versioned result of comparing two check snapshots.
type Document struct {
	SchemaVersion int      `json:"schema_version"`
	Before        string   `json:"before"`
	After         string   `json:"after"`
	Regressions   int      `json:"regressions"`
	Recoveries    int      `json:"recoveries"`
	Changes       []Change `json:"changes"`
}

// Change records a state transition or evidence change for one endpoint.
type Change struct {
	Endpoint string `json:"endpoint"`
	Address  string `json:"address,omitempty"`
	Kind     string `json:"kind"`
	Field    string `json:"field,omitempty"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
}

// Compare builds a deterministic diff between two sets of endpoint results.
func Compare(before, after []report.Result) (Document, error) {
	left, err := indexResults(before)
	if err != nil {
		return Document{}, fmt.Errorf("before snapshot: %w", err)
	}
	right, err := indexResults(after)
	if err != nil {
		return Document{}, fmt.Errorf("after snapshot: %w", err)
	}

	names := make([]string, 0, len(left)+len(right))
	seen := make(map[string]bool, len(left)+len(right))
	for name := range left {
		seen[name] = true
		names = append(names, name)
	}
	for name := range right {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	doc := Document{SchemaVersion: SchemaVersion, Changes: []Change{}}
	for _, name := range names {
		oldResult, hadOld := left[name]
		newResult, hasNew := right[name]
		switch {
		case !hadOld:
			kind := EndpointAdded
			if newResult.Decision == policy.Fail {
				kind = Regression
				doc.Regressions++
			}
			doc.Changes = append(doc.Changes, Change{
				Endpoint: name, Kind: kind, Before: "absent", After: string(newResult.Decision),
			})
		case !hasNew:
			doc.Changes = append(doc.Changes, Change{
				Endpoint: name, Kind: EndpointRemoved, Before: string(oldResult.Decision), After: "absent",
			})
		default:
			if oldResult.Decision == policy.Pass && newResult.Decision == policy.Fail {
				doc.Regressions++
				doc.Changes = append(doc.Changes, Change{
					Endpoint: name, Kind: Regression, Before: string(oldResult.Decision), After: string(newResult.Decision),
				})
			} else if oldResult.Decision == policy.Fail && newResult.Decision == policy.Pass {
				doc.Recoveries++
				doc.Changes = append(doc.Changes, Change{
					Endpoint: name, Kind: Recovery, Before: string(oldResult.Decision), After: string(newResult.Decision),
				})
			}
			doc.Changes = append(doc.Changes, compareEvidence(name, oldResult.Observation, newResult.Observation)...)
		}
	}
	return doc, nil
}

func indexResults(results []report.Result) (map[string]report.Result, error) {
	indexed := make(map[string]report.Result, len(results))
	for _, result := range results {
		if result.Endpoint == "" {
			return nil, fmt.Errorf("endpoint name must not be empty")
		}
		if result.Decision != policy.Pass && result.Decision != policy.Fail {
			return nil, fmt.Errorf("endpoint %q has unsupported decision %q", result.Endpoint, result.Decision)
		}
		if _, exists := indexed[result.Endpoint]; exists {
			return nil, fmt.Errorf("duplicate endpoint %q", result.Endpoint)
		}
		replicas := make(map[string]bool, len(result.Observation.Replicas))
		for _, replica := range result.Observation.Replicas {
			if replica.Address == "" {
				return nil, fmt.Errorf("endpoint %q has a replica with no address", result.Endpoint)
			}
			if replicas[replica.Address] {
				return nil, fmt.Errorf("endpoint %q has duplicate replica address %q", result.Endpoint, replica.Address)
			}
			replicas[replica.Address] = true
		}
		indexed[result.Endpoint] = result
	}
	return indexed, nil
}

func compareEvidence(endpoint string, before, after probe.Observation) []Change {
	if len(before.Replicas) == 0 && len(after.Replicas) == 0 {
		if before.TLS == nil || after.TLS == nil {
			return nil
		}
		return compareTLS(endpoint, "", before.TLS, after.TLS)
	}
	oldTLS := indexTLS(before)
	newTLS := indexTLS(after)
	addresses := make([]string, 0, len(oldTLS)+len(newTLS))
	seen := make(map[string]bool, len(oldTLS)+len(newTLS))
	for address := range oldTLS {
		seen[address] = true
		addresses = append(addresses, address)
	}
	for address := range newTLS {
		if !seen[address] {
			addresses = append(addresses, address)
		}
	}
	sort.Strings(addresses)

	var changes []Change
	for _, address := range addresses {
		oldState, hadOld := oldTLS[address]
		newState, hasNew := newTLS[address]
		if !hadOld {
			changes = append(changes, Change{Endpoint: endpoint, Address: address, Kind: ReplicaAdded})
			continue
		}
		if !hasNew {
			changes = append(changes, Change{Endpoint: endpoint, Address: address, Kind: ReplicaRemoved})
			continue
		}
		changes = append(changes, compareTLS(endpoint, address, oldState, newState)...)
	}
	return changes
}

func indexTLS(observation probe.Observation) map[string]*probe.TLSState {
	out := make(map[string]*probe.TLSState)
	for _, replica := range observation.Replicas {
		out[replica.Address] = replica.TLS
	}
	return out
}

func compareTLS(endpoint, address string, before, after *probe.TLSState) []Change {
	if before == nil || after == nil {
		return nil
	}
	var changes []Change
	if oldLeaf, ok := leafFingerprint(before); ok {
		if newLeaf, hasNewLeaf := leafFingerprint(after); hasNewLeaf && oldLeaf != newLeaf {
			changes = append(changes, Change{
				Endpoint: endpoint, Address: address, Kind: CertificateRotation,
				Field: report.DriftLeafCertificate, Before: oldLeaf, After: newLeaf,
			})
		}
	}
	changes = append(changes, compareCertificateField(
		endpoint, address, report.DriftLeafSPKI, leafSPKIFingerprint(before), leafSPKIFingerprint(after),
	)...)
	changes = append(changes, compareCertificateField(
		endpoint, address, report.DriftIssuer, issuerFingerprint(before), issuerFingerprint(after),
	)...)
	parameters := []struct {
		field string
		old   string
		new   string
	}{
		{"tls_version", before.Version, after.Version},
		{"cipher_suite", before.CipherSuite, after.CipherSuite},
		{"alpn", before.ALPN, after.ALPN},
		{"key_exchange_group", before.KeyExchangeGroup, after.KeyExchangeGroup},
		{"key_exchange_class", before.KeyExchangeClass, after.KeyExchangeClass},
	}
	for _, parameter := range parameters {
		if parameter.old != parameter.new {
			changes = append(changes, Change{
				Endpoint: endpoint, Address: address, Kind: TLSParameterShift,
				Field: parameter.field, Before: parameter.old, After: parameter.new,
			})
		}
	}
	if before.DidResume != nil && after.DidResume != nil && *before.DidResume != *after.DidResume {
		changes = append(changes, Change{
			Endpoint: endpoint, Address: address, Kind: TLSParameterShift,
			Field: "did_resume", Before: fmt.Sprint(*before.DidResume), After: fmt.Sprint(*after.DidResume),
		})
	}
	return changes
}

func compareCertificateField(endpoint, address, field, before, after string) []Change {
	if before == "" || after == "" || before == after {
		return nil
	}
	return []Change{{
		Endpoint: endpoint, Address: address, Kind: CertificateRotation,
		Field: field, Before: before, After: after,
	}}
}

func leafFingerprint(state *probe.TLSState) (string, bool) {
	if state == nil || len(state.VerifiedChain) == 0 || state.VerifiedChain[0].SHA256 == "" {
		return "", false
	}
	return state.VerifiedChain[0].SHA256, true
}

func leafSPKIFingerprint(state *probe.TLSState) string {
	if state == nil || len(state.VerifiedChain) == 0 {
		return ""
	}
	return state.VerifiedChain[0].SPKISHA256
}

func issuerFingerprint(state *probe.TLSState) string {
	if state == nil || len(state.VerifiedChain) < 2 {
		return ""
	}
	return state.VerifiedChain[1].SHA256
}
