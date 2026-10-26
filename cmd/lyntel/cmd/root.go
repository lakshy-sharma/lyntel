package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"github.com/lakshy-sharma/lyntel/internal/config"
)

var (
	cfgFile string
	logger  *zap.Logger
	cfg     *config.Config
)

var rootCmd = &cobra.Command{
	Use:   "lyntel",
	Short: "Lynis findings → threat intelligence pipeline",
	Long: `lyntel enriches Lynis audit findings with CVE data, CVSS scores,
EPSS exploit probability, and CISA KEV status — then ranks them by
configurable priority so you know what to fix first.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		return initConfig()
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "",
		"config file (default: /etc/lyntel/config.yaml)")
	rootCmd.PersistentFlags().Bool("debug", false, "enable debug logging")

	// Bind flags to viper so config file + env + flags all work together
	_ = viper.BindPFlag("debug", rootCmd.PersistentFlags().Lookup("debug"))
}

func initConfig() error {
	var err error

	// Logger — swap to production logger once config is loaded
	logger, err = zap.NewDevelopment()
	if err != nil {
		return fmt.Errorf("failed to initialise logger: %w", err)
	}

	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
		viper.AddConfigPath("/etc/lyntel")
		viper.AddConfigPath("$HOME/.lyntel")
		viper.AddConfigPath(".")
	}

	// ENV vars: LYNTEL_NVD_API_KEY etc.
	viper.SetEnvPrefix("LYNTEL")
	viper.AutomaticEnv()

	// Config file is optional — defaults cover a working install
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return fmt.Errorf("error reading config: %w", err)
		}
	}

	cfg, err = config.Load()
	if err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	if cfg.Debug {
		logger.Info("config loaded", zap.String("file", viper.ConfigFileUsed()))
	}

	return nil
}
