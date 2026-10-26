package priority

import (
	"sort"

	"github.com/lakshy-sharma/lyntel/internal/config"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
)

// ScoredFinding attaches a computed priority score to an enriched finding.
type ScoredFinding struct {
	enricher.ScoredFinding

	// PriorityScore is the weighted composite score (0.0–10.0).
	PriorityScore float64

	// PriorityLabel is the human-readable band: CRITICAL|HIGH|MEDIUM|LOW.
	PriorityLabel string
}

// Scorer computes priority scores using user-configurable weights.
type Scorer struct {
	cfg config.PriorityConfig
}

// NewScorer returns a Scorer backed by the given config.
func NewScorer(cfg config.PriorityConfig) *Scorer {
	return &Scorer{cfg: cfg}
}

// Score computes and attaches a PriorityScore to each finding, then
// returns the slice sorted highest-priority first.
//
// Formula (all components normalised to 0–1 before weighting):
//
//	score = (cvss_weight × cvss/10) + (epss_weight × epss) + (kev_bonus × kev)
//	      × 10   (scaled back to 0–10 for readability)
func (s *Scorer) Score(findings []enricher.ScoredFinding) []ScoredFinding {
	result := make([]ScoredFinding, 0, len(findings))

	for _, f := range findings {
		ps := s.computeScore(f)
		result = append(result, ScoredFinding{
			ScoredFinding: f,
			PriorityScore: ps,
			PriorityLabel: s.label(ps),
		})
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].PriorityScore > result[j].PriorityScore
	})

	return result
}

func (s *Scorer) computeScore(f enricher.ScoredFinding) float64 {
	w := s.cfg.Weights

	// CVSS: take the highest base score across all enriched CVEs
	cvssNorm := s.maxCVSS(f) / 10.0

	// EPSS: take the highest EPSS score across all enriched CVEs
	epss := s.maxEPSS(f)

	// KEV: binary — 1.0 if any enriched CVE is in KEV, else 0.0
	kev := 0.0
	for _, cve := range f.EnrichedCVEs {
		if cve.InKEV {
			kev = 1.0
			break
		}
	}

	raw := (w.CVSS * cvssNorm) + (w.EPSS * epss) + (w.KEVBonus * kev)
	return raw * 10.0
}

func (s *Scorer) maxCVSS(f enricher.ScoredFinding) float64 {
	max := 0.0
	for _, cve := range f.EnrichedCVEs {
		if cve.CVSS != nil && cve.CVSS.BaseScore > max {
			max = cve.CVSS.BaseScore
		}
	}
	// Fall back to severity hint from local map
	if max == 0 {
		max = hintToScore(f.SeverityHint)
	}
	return max
}

func (s *Scorer) maxEPSS(f enricher.ScoredFinding) float64 {
	max := 0.0
	for _, cve := range f.EnrichedCVEs {
		if cve.EPSS != nil && cve.EPSS.Score > max {
			max = cve.EPSS.Score
		}
	}
	return max
}

func (s *Scorer) label(score float64) string {
	t := s.cfg.Thresholds
	switch {
	case score >= t.Critical:
		return "CRITICAL"
	case score >= t.High:
		return "HIGH"
	case score >= t.Medium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// hintToScore converts a local-map severity hint to a rough CVSS
// equivalent when no enrichment data is available.
func hintToScore(hint string) float64 {
	switch hint {
	case "CRITICAL":
		return 9.0
	case "HIGH":
		return 7.5
	case "MEDIUM":
		return 5.0
	case "LOW":
		return 2.5
	default:
		return 0.0
	}
}
