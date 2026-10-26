package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

// pluginCmd is the entry point when lyntel is called by the Lynis
// phase2 shell wrapper. It receives a findings file (one test ID per
// line) written by the shell wrapper, runs the same enrichment pipeline
// as scan, and appends cve_tracer_finding[] lines back to the Lynis
// report file so they appear in lynis-report.dat.
var pluginCmd = &cobra.Command{
	Use:     "plugin",
	Short:   "Run as a Lynis phase2 plugin (called by the shell wrapper)",
	Example: `  lyntel plugin --findings /tmp/lynis-findings.txt --report /var/log/lynis-report.dat`,
	RunE:    runPlugin,
}

func init() {
	rootCmd.AddCommand(pluginCmd)

	pluginCmd.Flags().String("findings", "", "path to findings file (test IDs, one per line)")
	pluginCmd.Flags().String("report", "/var/log/lynis-report.dat", "path to lynis-report.dat to append to")
	pluginCmd.MarkFlagRequired("findings")
}

func runPlugin(cmd *cobra.Command, args []string) error {
	findingsPath, _ := cmd.Flags().GetString("findings")
	reportPath, _ := cmd.Flags().GetString("report")

	// TODO: read findingsPath → synthesise a minimal report file path
	// for the pipeline, then append results to reportPath.
	// Shares runPipeline() with scan — just different I/O wiring.
	_ = findingsPath
	_ = reportPath

	return fmt.Errorf("plugin command: not yet implemented")
}
