package config

import (
	"fmt"
	"time"

	"github.com/spf13/viper"
)

// Config is the root configuration structure.
// All fields map to YAML keys and LYNTEL_* env vars via viper.
type Config struct {
	Debug    bool           `mapstructure:"debug"`
	Sources  SourcesConfig  `mapstructure:"sources"`
	Cache    CacheConfig    `mapstructure:"cache"`
	Priority PriorityConfig `mapstructure:"priority"`
	Output   OutputConfig   `mapstructure:"output"`
}

type SourcesConfig struct {
	LocalMap bool       `mapstructure:"local_map"`
	NVD      NVDConfig  `mapstructure:"nvd"`
	EPSS     EPSSConfig `mapstructure:"epss"`
	KEV      KEVConfig  `mapstructure:"kev"`
}

type NVDConfig struct {
	Enabled  bool          `mapstructure:"enabled"`
	APIKey   string        `mapstructure:"api_key"`
	Timeout  time.Duration `mapstructure:"timeout"`
	MaxRetry int           `mapstructure:"max_retry"`
}

type EPSSConfig struct {
	Enabled bool          `mapstructure:"enabled"`
	Timeout time.Duration `mapstructure:"timeout"`
}

type KEVConfig struct {
	Enabled  bool          `mapstructure:"enabled"`
	CacheTTL time.Duration `mapstructure:"cache_ttl"`
	Timeout  time.Duration `mapstructure:"timeout"`
}

type CacheConfig struct {
	Dir string        `mapstructure:"dir"`
	TTL time.Duration `mapstructure:"ttl"`
}

// PriorityConfig lets users tune the scoring formula.
// Score = (CVSSWeight * cvss_normalised) + (EPSSWeight * epss) + kev_bonus
// Weights should sum to 1.0 (validated on load).
type PriorityConfig struct {
	Weights    PriorityWeights    `mapstructure:"weights"`
	Thresholds PriorityThresholds `mapstructure:"thresholds"`
}

type PriorityWeights struct {
	CVSS     float64 `mapstructure:"cvss"`
	EPSS     float64 `mapstructure:"epss"`
	KEVBonus float64 `mapstructure:"kev_bonus"`
}

type PriorityThresholds struct {
	Critical float64 `mapstructure:"critical"`
	High     float64 `mapstructure:"high"`
	Medium   float64 `mapstructure:"medium"`
}

type OutputConfig struct {
	Format string `mapstructure:"format"` // table | json | markdown
	Color  bool   `mapstructure:"color"`
}

// Load reads config from viper (which has already consumed the config
// file, env vars, and CLI flags) and applies defaults.
func Load() (*Config, error) {
	setDefaults()

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}

	if err := validate(&cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func setDefaults() {
	viper.SetDefault("debug", false)

	viper.SetDefault("sources.local_map", true)

	viper.SetDefault("sources.nvd.enabled", true)
	viper.SetDefault("sources.nvd.api_key", "")
	viper.SetDefault("sources.nvd.timeout", "10s")
	viper.SetDefault("sources.nvd.max_retry", 3)

	viper.SetDefault("sources.epss.enabled", true)
	viper.SetDefault("sources.epss.timeout", "10s")

	viper.SetDefault("sources.kev.enabled", false)
	viper.SetDefault("sources.kev.cache_ttl", "24h")
	viper.SetDefault("sources.kev.timeout", "15s")

	viper.SetDefault("cache.dir", "/var/cache/lyntel")
	viper.SetDefault("cache.ttl", "24h")

	viper.SetDefault("priority.weights.cvss", 0.5)
	viper.SetDefault("priority.weights.epss", 0.4)
	viper.SetDefault("priority.weights.kev_bonus", 0.1)

	viper.SetDefault("priority.thresholds.critical", 8.0)
	viper.SetDefault("priority.thresholds.high", 6.0)
	viper.SetDefault("priority.thresholds.medium", 4.0)

	viper.SetDefault("output.format", "table")
	viper.SetDefault("output.color", true)
}

func validate(cfg *Config) error {
	w := cfg.Priority.Weights
	sum := w.CVSS + w.EPSS + w.KEVBonus
	// Allow a small float rounding tolerance
	if sum < 0.99 || sum > 1.01 {
		return fmt.Errorf(
			"priority.weights must sum to 1.0 (got cvss=%.2f + epss=%.2f + kev_bonus=%.2f = %.2f)",
			w.CVSS, w.EPSS, w.KEVBonus, sum,
		)
	}

	t := cfg.Priority.Thresholds
	if t.Critical <= t.High || t.High <= t.Medium || t.Medium <= 0 {
		return fmt.Errorf(
			"priority.thresholds must satisfy critical > high > medium > 0 (got %.1f > %.1f > %.1f)",
			t.Critical, t.High, t.Medium,
		)
	}

	return nil
}
