package report

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/vbhandari/tlswatch/internal/policy"
)

type junitSuite struct {
	XMLName  xml.Name    `xml:"testsuite"`
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Classname string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// EncodeJUnit writes one test case per endpoint with failed findings attached.
func (r Report) EncodeJUnit(w io.Writer) error {
	suite := junitSuite{Name: "tlswatch", Tests: len(r.Results), Cases: make([]junitCase, 0, len(r.Results))}
	for _, result := range r.Results {
		duration := result.Observation.DurationMS
		test := junitCase{
			Classname: "tlswatch",
			Name:      result.Endpoint,
			Time:      strconv.FormatFloat(float64(duration)/1000, 'f', 3, 64),
		}
		if result.Decision == policy.Fail {
			suite.Failures++
			messages := make([]string, 0, len(result.Findings))
			for _, finding := range result.Findings {
				if finding.Status == policy.Fail {
					messages = append(messages, finding.Rule+": "+finding.Message)
				}
			}
			message := "endpoint policy failed"
			if len(messages) > 0 {
				message = messages[0]
			}
			test.Failure = &junitFailure{
				Type: "policy_failure", Message: message, Text: strings.Join(messages, "\n"),
			}
		}
		suite.Cases = append(suite.Cases, test)
	}
	data, err := xml.MarshalIndent(suite, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JUnit XML: %w", err)
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return fmt.Errorf("write JUnit XML header: %w", err)
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write JUnit XML: %w", err)
	}
	return nil
}

func (r Report) WriteJUnitFile(path string) error {
	return writeAtomic(path, "junit", r.EncodeJUnit)
}
