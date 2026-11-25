package profile

import (
	"strings"
	"testing"
)

func TestPQConfigurationValidation(t *testing.T) {
	base := "version: 1\nendpoints:\n  - name: lab\n    address: localhost:443\n    server_name: localhost\n    trust: {ca_file: ca.pem}\n"
	for _, tt := range []struct {
		name, extra, want string
	}{
		{"hybrid", "    key_exchange: pq_preferred\n    policy: {require_pq_key_exchange: true, max_chain_bytes: 4096}\n", ""},
		{"classical", "    key_exchange: classical\n", ""},
		{"unknown", "    key_exchange: pq_only\n", "key_exchange:"},
		{"conflict", "    key_exchange: classical\n    policy: {require_pq_key_exchange: true}\n", "conflicts"},
		{"zero size", "    policy: {max_chain_bytes: 0}\n", "max_chain_bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(base+tt.extra), t.TempDir())
			if tt.want == "" && err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}
