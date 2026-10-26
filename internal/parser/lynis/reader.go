package lynis

import (
	"bufio"
	"io"
	"strings"

	"github.com/lakshy-sharma/lyntel/internal/parser"
)

// readReport is the core I/O loop. It scans every line once,
// routing metadata lines to parseMetaLine and finding lines to
// parseFindingLine. It never fails on a single bad line.
func readReport(r io.Reader) (parser.ReportMetadata, []parser.Finding, error) {
	var (
		meta     parser.ReportMetadata
		findings []parser.Finding
	)

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		switch {
		case strings.HasPrefix(line, "warning[]="):
			f, ok := parseFindingLine(line, parser.SeverityWarning)
			if ok {
				findings = append(findings, f)
			}

		case strings.HasPrefix(line, "suggestion[]="):
			f, ok := parseFindingLine(line, parser.SeveritySuggestion)
			if ok {
				findings = append(findings, f)
			}

		default:
			parseMetaLine(line, &meta)
		}
	}

	return meta, findings, scanner.Err()
}
