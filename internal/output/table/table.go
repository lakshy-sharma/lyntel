package table

import (
	"fmt"
	"io"
	"strings"

	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

// ANSI colour codes
const (
	colReset  = "\033[0m"
	colBold   = "\033[1m"
	colRed    = "\033[1;31m"
	colOrange = "\033[0;31m"
	colYellow = "\033[0;33m"
	colGreen  = "\033[0;32m"
	colCyan   = "\033[0;36m"
)

var severityColour = map[string]string{
	"CRITICAL": colRed,
	"HIGH":     colOrange,
	"MEDIUM":   colYellow,
	"LOW":      colGreen,
}

// Writer writes a coloured summary table to w.
type Writer struct {
	w io.Writer
}

func New(w io.Writer) *Writer { return &Writer{w: w} }

func (t *Writer) Write(meta parser.ReportMetadata, findings []priority.ScoredFinding) error {
	t.header(meta)
	if len(findings) == 0 {
		fmt.Fprintln(t.w, "  No findings to display.")
		return nil
	}
	t.table(findings)
	t.footer(findings)
	return nil
}

func (t *Writer) header(meta parser.ReportMetadata) {
	sep := strings.Repeat("─", 78)
	fmt.Fprintln(t.w, sep)
	fmt.Fprintf(t.w, "  %slyntel%s  CVE Intelligence Report\n", colBold, colReset)
	fmt.Fprintf(t.w, "  Host: %-30s  OS: %s\n", meta.Hostname, meta.OS)
	fmt.Fprintf(t.w, "  Lynis: %-29s  Hardening index: %d/100\n",
		meta.LynisVersion, meta.HardeningIndex)
	fmt.Fprintln(t.w, sep)
	fmt.Fprintf(t.w, "  %-14s %-10s %-6s %-6s %-5s %-8s  %s\n",
		"Test ID", "Priority", "CVSS", "EPSS", "KEV", "Score", "Top CVE")
	fmt.Fprintln(t.w, "  "+strings.Repeat("─", 74))
}

func (t *Writer) table(findings []priority.ScoredFinding) {
	for _, f := range findings {
		col := severityColour[f.PriorityLabel]

		cvss := "n/a"
		epss := "n/a"
		kev := " "
		topCVE := "—"

		if f.CVEIDs != nil && len(f.CVEIDs) > 0 {
			topCVE = f.CVEIDs[0]
		}
		for _, cve := range f.EnrichedCVEs {
			if cve.CVSS != nil {
				cvss = fmt.Sprintf("%.1f", cve.CVSS.BaseScore)
			}
			if cve.EPSS != nil {
				epss = fmt.Sprintf("%.3f", cve.EPSS.Score)
			}
			if cve.InKEV {
				kev = "✓"
			}
			break // show first enriched CVE in the table row
		}

		fmt.Fprintf(t.w, "  %-14s %s%-10s%s %-6s %-6s %-5s %-8.2f  %s\n",
			f.TestID,
			col, f.PriorityLabel, colReset,
			cvss, epss, kev,
			f.PriorityScore,
			topCVE,
		)
	}
}

func (t *Writer) footer(findings []priority.ScoredFinding) {
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.PriorityLabel]++
	}
	sep := strings.Repeat("─", 78)
	fmt.Fprintln(t.w, "  "+sep)
	fmt.Fprintf(t.w, "  Total: %d  %sCRITICAL: %d%s  HIGH: %d  MEDIUM: %d  LOW: %d\n",
		len(findings),
		colRed, counts["CRITICAL"], colReset,
		counts["HIGH"], counts["MEDIUM"], counts["LOW"],
	)
	fmt.Fprintln(t.w, sep)
}
