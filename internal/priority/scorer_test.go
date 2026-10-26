package priority

import (
	"testing"

	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
	"github.com/lakshy-sharma/lyntel/internal/mapper"
	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// defaultConfig returns weights that sum to 1.0 and valid thresholds.
func defaultConfig() config.PriorityConfig {
	return config.PriorityConfig{
		Weights: config.PriorityWeights{
			CVSS:     0.5,
			EPSS:     0.4,
			KEVBonus: 0.1,
		},
		Thresholds: config.PriorityThresholds{
			Critical: 8.0,
			High:     6.0,
			Medium:   4.0,
		},
	}
}

func scoredFinding(testID string, cvss float64, epss float64, inKEV bool) enricher.ScoredFinding {
	cveData := enricher.EnrichedCVE{CVEID: "CVE-0000-0001"}
	if cvss > 0 {
		cveData.CVSS = &enricher.CVSSData{BaseScore: cvss}
	}
	if epss > 0 {
		cveData.EPSS = &enricher.EPSSData{Score: epss}
	}
	cveData.InKEV = inKEV

	return enricher.ScoredFinding{
		MappedFinding: mapper.MappedFinding{
			Finding: parser.Finding{
				TestID:   testID,
				Severity: parser.SeverityWarning,
			},
			CVEIDs: []string{"CVE-0000-0001"},
		},
		EnrichedCVEs: map[string]enricher.EnrichedCVE{
			"CVE-0000-0001": cveData,
		},
	}
}

// ---------------------------------------------------------------------------
// Formula correctness
// ---------------------------------------------------------------------------

func TestScore_Formula(t *testing.T) {
	cfg := defaultConfig()
	s := NewScorer(cfg)

	// CVSS=10 (normalised=1.0), EPSS=1.0, KEV=1
	// raw = (0.5*1.0) + (0.4*1.0) + (0.1*1.0) = 1.0 → ×10 = 10.0
	in := []enricher.ScoredFinding{scoredFinding("SSH-7408", 10.0, 1.0, true)}
	out := s.Score(in)
	if out[0].PriorityScore != 10.0 {
		t.Errorf("score=%.2f, want 10.0", out[0].PriorityScore)
	}
}

func TestScore_NoCVEData(t *testing.T) {
	cfg := defaultConfig()
	s := NewScorer(cfg)

	// No enrichment, no severity hint → all zeros → score 0
	f := enricher.ScoredFinding{
		MappedFinding: mapper.MappedFinding{
			Finding: parser.Finding{TestID: "UNKN-9999"},
		},
		EnrichedCVEs: map[string]enricher.EnrichedCVE{},
	}
	out := s.Score([]enricher.ScoredFinding{f})
	if out[0].PriorityScore != 0.0 {
		t.Errorf("score=%.2f, want 0.0", out[0].PriorityScore)
	}
}

func TestScore_SeverityHintFallback(t *testing.T) {
	cfg := defaultConfig()
	s := NewScorer(cfg)

	// No CVSS data, but SeverityHint=HIGH (maps to 7.5)
	// raw = (0.5 * 7.5/10) + (0.4 * 0) + (0.1 * 0) = 0.375 → ×10 = 3.75
	f := enricher.ScoredFinding{
		MappedFinding: mapper.MappedFinding{
			Finding:      parser.Finding{TestID: "SSH-7408"},
			SeverityHint: "HIGH",
		},
		EnrichedCVEs: map[string]enricher.EnrichedCVE{},
	}
	out := s.Score([]enricher.ScoredFinding{f})
	want := 3.75
	if abs(out[0].PriorityScore-want) > 0.01 {
		t.Errorf("score=%.4f, want %.4f", out[0].PriorityScore, want)
	}
}

func TestScore_SortedDescending(t *testing.T) {
	cfg := defaultConfig()
	s := NewScorer(cfg)

	in := []enricher.ScoredFinding{
		scoredFinding("LOW-0001", 2.0, 0.01, false),
		scoredFinding("HIGH-0002", 9.8, 0.9, true),
		scoredFinding("MED-0003", 5.0, 0.3, false),
	}
	out := s.Score(in)

	for i := 1; i < len(out); i++ {
		if out[i].PriorityScore > out[i-1].PriorityScore {
			t.Errorf("results not sorted: [%d]=%.2f > [%d]=%.2f",
				i, out[i].PriorityScore, i-1, out[i-1].PriorityScore)
		}
	}
}

// ---------------------------------------------------------------------------
// Label thresholds
// ---------------------------------------------------------------------------

func TestScore_Labels(t *testing.T) {
	cfg := defaultConfig() // critical≥8, high≥6, medium≥4
	s := NewScorer(cfg)

	tests := []struct {
		cvss  float64
		epss  float64
		kev   bool
		label string
	}{
		// score = (0.5*(10/10) + 0.4*1.0 + 0.1*1.0)*10 = 10.0 → CRITICAL
		{10.0, 1.0, true, "CRITICAL"},
		// score = (0.5*(8/10))*10 = 4.0 → MEDIUM
		{8.0, 0.0, false, "MEDIUM"},
		// zero → LOW
		{0.0, 0.0, false, "LOW"},
	}

	for _, tt := range tests {
		in := []enricher.ScoredFinding{scoredFinding("T-0001", tt.cvss, tt.epss, tt.kev)}
		out := s.Score(in)
		if out[0].PriorityLabel != tt.label {
			t.Errorf("cvss=%.1f epss=%.2f kev=%v → label=%q, want %q",
				tt.cvss, tt.epss, tt.kev, out[0].PriorityLabel, tt.label)
		}
	}
}

func TestScore_Empty(t *testing.T) {
	s := NewScorer(defaultConfig())
	out := s.Score(nil)
	if len(out) != 0 {
		t.Errorf("expected empty, got %d", len(out))
	}
}

// ---------------------------------------------------------------------------
// hintToScore
// ---------------------------------------------------------------------------

func TestHintToScore(t *testing.T) {
	tests := []struct {
		hint string
		want float64
	}{
		{"CRITICAL", 9.0},
		{"HIGH", 7.5},
		{"MEDIUM", 5.0},
		{"LOW", 2.5},
		{"", 0.0},
		{"unknown", 0.0},
	}
	for _, tt := range tests {
		got := hintToScore(tt.hint)
		if got != tt.want {
			t.Errorf("hintToScore(%q)=%.1f, want %.1f", tt.hint, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// KEV flag influence
// ---------------------------------------------------------------------------

func TestScore_KEVRaisesScore(t *testing.T) {
	s := NewScorer(defaultConfig())

	withoutKEV := s.Score([]enricher.ScoredFinding{scoredFinding("A-001", 5.0, 0.2, false)})
	withKEV := s.Score([]enricher.ScoredFinding{scoredFinding("A-001", 5.0, 0.2, true)})

	if withKEV[0].PriorityScore <= withoutKEV[0].PriorityScore {
		t.Errorf("KEV should raise score: with=%.2f without=%.2f",
			withKEV[0].PriorityScore, withoutKEV[0].PriorityScore)
	}
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}
