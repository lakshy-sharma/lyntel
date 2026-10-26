package json

import (
	"encoding/json"
	"io"

	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

// report is the top-level JSON schema.
type report struct {
	Meta     metaJSON      `json:"meta"`
	Findings []findingJSON `json:"findings"`
}

type metaJSON struct {
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	LynisVersion   string `json:"lynis_version"`
	HardeningIndex int    `json:"hardening_index"`
	ScanTimestamp  string `json:"scan_timestamp,omitempty"`
}

type findingJSON struct {
	TestID        string    `json:"test_id"`
	Severity      string    `json:"source_severity"`
	Description   string    `json:"description"`
	PriorityScore float64   `json:"priority_score"`
	PriorityLabel string    `json:"priority_label"`
	CVEs          []cveJSON `json:"cves"`
	InLocalMap    bool      `json:"in_local_map"`
}

type cveJSON struct {
	ID          string   `json:"id"`
	Description string   `json:"description,omitempty"`
	CVSSScore   float64  `json:"cvss_base_score,omitempty"`
	CVSSSev     string   `json:"cvss_severity,omitempty"`
	EPSSScore   float64  `json:"epss_score,omitempty"`
	EPSSPct     float64  `json:"epss_percentile,omitempty"`
	InKEV       bool     `json:"in_kev"`
	References  []string `json:"references,omitempty"`
}

// Writer serialises findings to JSON.
type Writer struct {
	w io.Writer
}

func New(w io.Writer) *Writer { return &Writer{w: w} }

func (j *Writer) Write(meta parser.ReportMetadata, findings []priority.ScoredFinding) error {
	r := report{
		Meta: metaJSON{
			Hostname:       meta.Hostname,
			OS:             meta.OS,
			LynisVersion:   meta.LynisVersion,
			HardeningIndex: meta.HardeningIndex,
		},
	}

	if !meta.ScanTimestamp.IsZero() {
		r.Meta.ScanTimestamp = meta.ScanTimestamp.Format("2006-01-02T15:04:05Z07:00")
	}

	for _, f := range findings {
		fj := findingJSON{
			TestID:        f.TestID,
			Severity:      string(f.Severity),
			Description:   f.Description,
			PriorityScore: f.PriorityScore,
			PriorityLabel: f.PriorityLabel,
			InLocalMap:    f.InLocalMap,
		}

		for _, id := range f.CVEIDs {
			cj := cveJSON{ID: id}
			if enriched, ok := f.EnrichedCVEs[id]; ok {
				cj.Description = enriched.Description
				cj.InKEV = enriched.InKEV
				cj.References = enriched.References
				if enriched.CVSS != nil {
					cj.CVSSScore = enriched.CVSS.BaseScore
					cj.CVSSSev = enriched.CVSS.BaseSeverity
				}
				if enriched.EPSS != nil {
					cj.EPSSScore = enriched.EPSS.Score
					cj.EPSSPct = enriched.EPSS.Percentile
				}
			}
			fj.CVEs = append(fj.CVEs, cj)
		}

		r.Findings = append(r.Findings, fj)
	}

	enc := json.NewEncoder(j.w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
