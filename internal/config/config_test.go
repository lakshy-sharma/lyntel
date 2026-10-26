package config

import (
	"testing"

	"github.com/spf13/viper"
)

// resetViper clears all viper state between tests so defaults apply cleanly.
func resetViper() {
	viper.Reset()
}

// ---------------------------------------------------------------------------
// validate: weight sum
// ---------------------------------------------------------------------------

func TestValidate_WeightsSumToOne(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.5, EPSS: 0.4, KEVBonus: 0.1},
			Thresholds: PriorityThresholds{Critical: 8.0, High: 6.0, Medium: 4.0},
		},
	}
	if err := validate(cfg); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
}

func TestValidate_WeightSumTooLow(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.3, EPSS: 0.3, KEVBonus: 0.1}, // sum=0.7
			Thresholds: PriorityThresholds{Critical: 8.0, High: 6.0, Medium: 4.0},
		},
	}
	if err := validate(cfg); err == nil {
		t.Error("expected error for weights sum=0.7")
	}
}

func TestValidate_WeightSumTooHigh(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.7, EPSS: 0.4, KEVBonus: 0.2}, // sum=1.3
			Thresholds: PriorityThresholds{Critical: 8.0, High: 6.0, Medium: 4.0},
		},
	}
	if err := validate(cfg); err == nil {
		t.Error("expected error for weights sum=1.3")
	}
}

func TestValidate_WeightToleranceAccepted(t *testing.T) {
	// 0.999 is within the ±0.01 tolerance window
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.499, EPSS: 0.4, KEVBonus: 0.1}, // sum=0.999
			Thresholds: PriorityThresholds{Critical: 8.0, High: 6.0, Medium: 4.0},
		},
	}
	if err := validate(cfg); err != nil {
		t.Errorf("0.999 should be within tolerance: %v", err)
	}
}

// ---------------------------------------------------------------------------
// validate: threshold ordering
// ---------------------------------------------------------------------------

func TestValidate_ThresholdsValid(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.5, EPSS: 0.4, KEVBonus: 0.1},
			Thresholds: PriorityThresholds{Critical: 9.0, High: 7.0, Medium: 5.0},
		},
	}
	if err := validate(cfg); err != nil {
		t.Errorf("valid thresholds rejected: %v", err)
	}
}

func TestValidate_CriticalNotHigherThanHigh(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.5, EPSS: 0.4, KEVBonus: 0.1},
			Thresholds: PriorityThresholds{Critical: 6.0, High: 8.0, Medium: 4.0}, // critical < high
		},
	}
	if err := validate(cfg); err == nil {
		t.Error("expected error when critical < high")
	}
}

func TestValidate_HighNotHigherThanMedium(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.5, EPSS: 0.4, KEVBonus: 0.1},
			Thresholds: PriorityThresholds{Critical: 8.0, High: 4.0, Medium: 6.0}, // high < medium
		},
	}
	if err := validate(cfg); err == nil {
		t.Error("expected error when high < medium")
	}
}

func TestValidate_MediumMustBePositive(t *testing.T) {
	cfg := &Config{
		Priority: PriorityConfig{
			Weights:    PriorityWeights{CVSS: 0.5, EPSS: 0.4, KEVBonus: 0.1},
			Thresholds: PriorityThresholds{Critical: 8.0, High: 6.0, Medium: 0.0},
		},
	}
	if err := validate(cfg); err == nil {
		t.Error("expected error when medium=0")
	}
}

// ---------------------------------------------------------------------------
// setDefaults
// ---------------------------------------------------------------------------

func TestSetDefaults_WeightsSumToOne(t *testing.T) {
	resetViper()
	setDefaults()

	cvss := viper.GetFloat64("priority.weights.cvss")
	epss := viper.GetFloat64("priority.weights.epss")
	kev := viper.GetFloat64("priority.weights.kev_bonus")

	sum := cvss + epss + kev
	if sum < 0.99 || sum > 1.01 {
		t.Errorf("default weights sum=%.4f, want ~1.0 (cvss=%.2f epss=%.2f kev=%.2f)",
			sum, cvss, epss, kev)
	}
}

func TestSetDefaults_NVDEnabledByDefault(t *testing.T) {
	resetViper()
	setDefaults()
	if !viper.GetBool("sources.nvd.enabled") {
		t.Error("NVD should be enabled by default")
	}
}

func TestSetDefaults_EPSSEnabledByDefault(t *testing.T) {
	resetViper()
	setDefaults()
	if !viper.GetBool("sources.epss.enabled") {
		t.Error("EPSS should be enabled by default")
	}
}

func TestSetDefaults_KEVDisabledByDefault(t *testing.T) {
	resetViper()
	setDefaults()
	if viper.GetBool("sources.kev.enabled") {
		t.Error("KEV should be disabled by default")
	}
}

func TestSetDefaults_CacheDirSet(t *testing.T) {
	resetViper()
	setDefaults()
	dir := viper.GetString("cache.dir")
	if dir == "" {
		t.Error("cache.dir should have a default")
	}
}

// ---------------------------------------------------------------------------
// Load (integration)
// ---------------------------------------------------------------------------

func TestLoad_Defaults(t *testing.T) {
	resetViper()
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg == nil {
		t.Fatal("Load() returned nil")
	}
	if !cfg.Sources.NVD.Enabled {
		t.Error("NVD should be enabled by default")
	}
	if cfg.Priority.Weights.CVSS <= 0 {
		t.Error("CVSS weight should be positive")
	}
}
