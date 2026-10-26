package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/cache"
	"github.com/lakshy-sharma/lyntel/internal/cleaner"
	"github.com/lakshy-sharma/lyntel/internal/enricher"
	"github.com/lakshy-sharma/lyntel/internal/enricher/epss"
	"github.com/lakshy-sharma/lyntel/internal/enricher/kev"
	"github.com/lakshy-sharma/lyntel/internal/enricher/nvd"
	"github.com/lakshy-sharma/lyntel/internal/mapper"
	"github.com/lakshy-sharma/lyntel/internal/output"
	lynisparser "github.com/lakshy-sharma/lyntel/internal/parser/lynis"
	"github.com/lakshy-sharma/lyntel/internal/priority"
	"github.com/lakshy-sharma/lyntel/internal/version"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan a Lynis report and enrich findings with CVE intelligence",
	Example: `  lyntel scan --report /var/log/lynis-report.dat
  lyntel scan --report /var/log/lynis-report.dat --format json --out ./findings.json
  lyntel scan --report /var/log/lynis-report.dat --no-nvd --no-epss`,
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)

	scanCmd.Flags().String("report", "/var/log/lynis-report.dat", "path to lynis-report.dat")
	scanCmd.Flags().String("format", "table", "output format: table | json | markdown")
	scanCmd.Flags().String("out", "", "write output to file (stdout if omitted)")
	scanCmd.Flags().Bool("no-nvd", false, "disable NVD enrichment for this run")
	scanCmd.Flags().Bool("no-epss", false, "disable EPSS enrichment for this run")
	scanCmd.Flags().Bool("no-kev", false, "disable CISA KEV enrichment for this run")
	scanCmd.Flags().Bool("offline", false, "disable all network calls (local map only)")
}

func runScan(cmd *cobra.Command, args []string) error {
	reportPath, _ := cmd.Flags().GetString("report")
	format, _ := cmd.Flags().GetString("format")
	outPath, _ := cmd.Flags().GetString("out")
	offline, _ := cmd.Flags().GetBool("offline")

	// Per-run overrides layered on top of config
	if offline {
		cfg.Sources.NVD.Enabled = false
		cfg.Sources.EPSS.Enabled = false
		cfg.Sources.KEV.Enabled = false
	}
	if v, _ := cmd.Flags().GetBool("no-nvd"); v {
		cfg.Sources.NVD.Enabled = false
	}
	if v, _ := cmd.Flags().GetBool("no-epss"); v {
		cfg.Sources.EPSS.Enabled = false
	}
	if v, _ := cmd.Flags().GetBool("no-kev"); v {
		cfg.Sources.KEV.Enabled = false
	}

	return runPipeline(cmd.Context(), reportPath, format, outPath)
}

// runPipeline is shared by both scan and plugin commands.
func runPipeline(ctx context.Context, reportPath, format, outPath string) error {
	// ── 1. Parse ──────────────────────────────────────────────────────
	f, err := os.Open(reportPath)
	if err != nil {
		return fmt.Errorf("cannot open report: %w", err)
	}
	defer f.Close()

	p := lynisparser.New()
	result, err := p.Parse(f)
	if err != nil {
		return fmt.Errorf("parse error: %w", err)
	}
	logger.Info("parsed report",
		zap.String("host", result.Metadata.Hostname),
		zap.Int("findings", len(result.Findings)),
	)

	// ── 2. Clean ──────────────────────────────────────────────────────
	clean := cleaner.New()
	findings, err := clean.Clean(result.Findings)
	if err != nil {
		return fmt.Errorf("cleaner error: %w", err)
	}
	logger.Info("cleaner done", zap.Int("unique_findings", len(findings)))

	// ── 3. Map test IDs → CVEs ────────────────────────────────────────
	m, err := mapper.New()
	if err != nil {
		return fmt.Errorf("mapper init error: %w", err)
	}
	mapped := m.Map(findings)

	// ── 4. Enrich ─────────────────────────────────────────────────────
	diskCache := cache.NewDisk(cfg.Cache.Dir, version.Version)

	var enrichers []enricher.Enricher
	if cfg.Sources.NVD.Enabled {
		enrichers = append(enrichers, nvd.New(cfg.Sources.NVD, diskCache, logger))
	}
	if cfg.Sources.EPSS.Enabled {
		enrichers = append(enrichers, epss.New(cfg.Sources.EPSS, diskCache, logger))
	}
	if cfg.Sources.KEV.Enabled {
		enrichers = append(enrichers, kev.New(cfg.Sources.KEV, diskCache, logger))
	}

	orch := enricher.NewOrchestrator(enrichers, logger)
	enriched, err := orch.Enrich(ctx, mapped)
	if err != nil {
		// Non-fatal: log and continue with whatever enrichment succeeded
		logger.Warn("enrichment partial failure", zap.Error(err))
	}

	// ── 5. Score + sort ───────────────────────────────────────────────
	scorer := priority.NewScorer(cfg.Priority)
	scored := scorer.Score(enriched)

	// ── 6. Output ─────────────────────────────────────────────────────
	w, err := output.NewWriter(format, outPath)
	if err != nil {
		return fmt.Errorf("output error: %w", err)
	}
	return w.Write(result.Metadata, scored)
}
