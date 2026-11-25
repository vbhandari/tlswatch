package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vbhandari/tlswatch/internal/policy"
	"github.com/vbhandari/tlswatch/internal/probe"
)

func formatReport() Report {
	started := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	return New("profile.yaml", started, []Result{
		{
			Endpoint: `api"&`,
			Decision: policy.Fail,
			Findings: []policy.Finding{{
				Rule: "http_status", Status: policy.Fail, Message: `response <bad> & "unexpected"`,
			}},
			Observation: probe.Observation{
				Endpoint: `api"&`, Address: "127.0.0.1:443", StartedAt: started, DurationMS: 120,
				Timings: &probe.Timings{HandshakeMS: floatPointer(12.5)},
				TLS: &probe.TLSState{VerifiedChain: []probe.Certificate{{
					NotAfter: started.Add(time.Hour),
				}}},
			},
		},
		{
			Endpoint: "replicas", Decision: policy.Pass,
			Observation: probe.Observation{
				Endpoint: "replicas", StartedAt: started,
				Replicas: []probe.ReplicaObservation{
					{Address: "127.0.0.1:443", TLS: &probe.TLSState{VerifiedChain: []probe.Certificate{{NotAfter: started.Add(2 * time.Hour)}}},
						Timings: &probe.Timings{HandshakeMS: floatPointer(20)}},
					{Address: "127.0.0.2:443", TLS: &probe.TLSState{VerifiedChain: []probe.Certificate{{NotAfter: started.Add(3 * time.Hour)}}},
						Timings: &probe.Timings{HandshakeMS: floatPointer(30)}},
				},
			},
		},
	})
}

func floatPointer(value float64) *float64 { return &value }

func TestEncodeJUnit(t *testing.T) {
	var buf bytes.Buffer
	if err := formatReport().EncodeJUnit(&buf); err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
		Cases    []struct {
			Name    string `xml:"name,attr"`
			Time    string `xml:"time,attr"`
			Failure *struct {
				Message string `xml:"message,attr"`
				Text    string `xml:",chardata"`
			} `xml:"failure"`
		} `xml:"testcase"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &suite); err != nil {
		t.Fatal(err)
	}
	if suite.Tests != 2 || suite.Failures != 1 || len(suite.Cases) != 2 ||
		suite.Cases[0].Name != `api"&` || suite.Cases[0].Time != "0.120" ||
		suite.Cases[0].Failure == nil ||
		suite.Cases[0].Failure.Message != `http_status: response <bad> & "unexpected"` ||
		suite.Cases[1].Failure != nil {
		t.Fatalf("JUnit suite = %+v", suite)
	}
}

func TestEncodeSARIFIncludesOnlyFailedFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := formatReport().EncodeSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Properties map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || doc.Schema != sarifSchema || len(doc.Runs) != 1 ||
		doc.Runs[0].Tool.Driver.Name != "TLS Watch" || len(doc.Runs[0].Tool.Driver.Rules) != 1 ||
		len(doc.Runs[0].Results) != 1 {
		t.Fatalf("SARIF document = %+v", doc)
	}
	result := doc.Runs[0].Results[0]
	if result.RuleID != "http_status" || result.Level != "error" ||
		result.Properties["endpoint"] != `api"&` ||
		!strings.Contains(result.Message.Text, `response <bad> & "unexpected"`) {
		t.Fatalf("SARIF result = %+v", result)
	}
}

func TestEncodeOpenMetricsIncludesEndpointExpiryHandshakeAndReplicaEvidence(t *testing.T) {
	var buf bytes.Buffer
	if err := formatReport().EncodeOpenMetrics(&buf); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, expected := range []string{
		`tlswatch_endpoint_pass{endpoint="api\"&"} 0`,
		`tlswatch_endpoint_pass{endpoint="replicas"} 1`,
		`tlswatch_cert_earliest_expiry_seconds{endpoint="api\"&",address="127.0.0.1:443"} 3600`,
		`tlswatch_handshake_duration_ms{endpoint="api\"&",address="127.0.0.1:443"} 12.5`,
		`tlswatch_handshake_duration_ms{endpoint="replicas",address="127.0.0.2:443"} 30`,
		"# EOF\n",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("OpenMetrics output missing %q:\n%s", expected, text)
		}
	}
	if expiryHelp, expirySample := strings.Index(text, "# HELP tlswatch_cert_earliest_expiry_seconds"),
		strings.Index(text, "tlswatch_cert_earliest_expiry_seconds{"); expiryHelp < 0 || expirySample < expiryHelp {
		t.Fatal("OpenMetrics expiry metadata does not precede its samples")
	}
	if expirySample, handshakeHelp, handshakeSample := strings.Index(text, "tlswatch_cert_earliest_expiry_seconds{"),
		strings.Index(text, "# HELP tlswatch_handshake_duration_ms"),
		strings.Index(text, "tlswatch_handshake_duration_ms{"); expirySample < 0 || handshakeHelp < expirySample || handshakeSample < handshakeHelp {
		t.Fatal("OpenMetrics family metadata and samples are out of order")
	}
}

func TestFormatWritersUseAtomicFiles(t *testing.T) {
	dir := t.TempDir()
	writes := []struct {
		name string
		fn   func(string) error
	}{
		{"junit.xml", formatReport().WriteJUnitFile},
		{"report.sarif", formatReport().WriteSARIFFile},
		{"metrics.txt", formatReport().WriteOpenMetricsFile},
	}
	for _, item := range writes {
		path := filepath.Join(dir, item.name)
		if err := item.fn(path); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(writes) {
		t.Fatalf("output files = %d, err = %v", len(entries), err)
	}
}
