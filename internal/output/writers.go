package output

// This file wires the concrete Writer implementations to NewWriter.
// Keeping the factory here avoids import cycles between sub-packages.

import (
	"io"

	"github.com/lakshy-sharma/lyntel/internal/output/json"
	"github.com/lakshy-sharma/lyntel/internal/output/table"
	"github.com/lakshy-sharma/lyntel/internal/parser"
	"github.com/lakshy-sharma/lyntel/internal/priority"
)

func newTableWriter(w io.Writer) Writer    { return table.New(w) }
func newJSONWriter(w io.Writer) Writer     { return json.New(w) }
func newMarkdownWriter(w io.Writer) Writer { return &markdownStub{w: w} }

// markdownStub — placeholder until the markdown formatter is implemented.
type markdownStub struct{ w io.Writer }

func (m *markdownStub) Write(meta parser.ReportMetadata, findings []priority.ScoredFinding) error {
	// TODO: implement markdown formatter
	return newTableWriter(m.w).Write(meta, findings)
}
