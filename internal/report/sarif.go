package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/vbhandari/tlswatch/internal/policy"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	RuleIndex  int               `json:"ruleIndex"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations"`
	Properties map[string]string `json:"properties"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// EncodeSARIF writes policy failures as SARIF 2.1.0 results associated with
// their endpoint's logical location.
func (r Report) EncodeSARIF(w io.Writer) error {
	driver := sarifDriver{
		Name:           "TLS Watch",
		InformationURI: "https://github.com/vbhandari/tlswatch",
		Rules:          []sarifRule{},
	}
	results := make([]sarifResult, 0)
	ruleIndexes := make(map[string]int)
	for _, endpoint := range r.Results {
		for _, finding := range endpoint.Findings {
			if finding.Status != policy.Fail {
				continue
			}
			ruleIndex, exists := ruleIndexes[finding.Rule]
			if !exists {
				ruleIndex = len(driver.Rules)
				ruleIndexes[finding.Rule] = ruleIndex
				driver.Rules = append(driver.Rules, sarifRule{
					ID: finding.Rule, Name: finding.Rule,
					ShortDescription: sarifMessage{Text: "TLS Watch policy rule: " + finding.Rule},
				})
			}
			message := strings.TrimSpace(endpoint.Endpoint + ": " + finding.Message)
			results = append(results, sarifResult{
				RuleID: finding.Rule, RuleIndex: ruleIndex, Level: "error",
				Message: sarifMessage{Text: message},
				Locations: []sarifLocation{{LogicalLocations: []sarifLogicalLocation{{
					Name: endpoint.Endpoint, Kind: "resource",
				}}}},
				Properties: map[string]string{"endpoint": endpoint.Endpoint},
			})
		}
	}
	doc := sarifDocument{
		Schema: sarifSchema, Version: "2.1.0",
		Runs: []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(doc); err != nil {
		return fmt.Errorf("encode SARIF: %w", err)
	}
	return nil
}

func (r Report) WriteSARIFFile(path string) error {
	return writeAtomic(path, "sarif", r.EncodeSARIF)
}
