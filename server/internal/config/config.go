package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

const (
	DefaultAddr              = ":8080"
	PreferredDBDir           = "/var/lib/grype-db"
	FallbackDBDir            = "./grype-db"
	DefaultUpdateInterval    = 24 * time.Hour
	DefaultMaxBuiltAge       = 30 * 24 * time.Hour
	DefaultUpdateCheckPeriod = 2 * time.Hour
)

type Config struct {
	Addr           string
	Token          string
	DBDir          string
	AutoUpdate     bool
	UpdateInterval time.Duration
	MaxBuiltAge    time.Duration
}

func Load() (Config, error) {
	cfg := Config{
		Addr:           envOr("GRYPE_SERVER_ADDR", DefaultAddr),
		Token:          os.Getenv("GRYPE_SERVER_TOKEN"),
		DBDir:          defaultDBDir(),
		AutoUpdate:     true,
		UpdateInterval: DefaultUpdateInterval,
		MaxBuiltAge:    DefaultMaxBuiltAge,
	}

	if v, ok := os.LookupEnv("GRYPE_DB_DIR"); ok && v != "" {
		cfg.DBDir = v
	}

	if v, ok := os.LookupEnv("GRYPE_DB_AUTO_UPDATE"); ok && v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid GRYPE_DB_AUTO_UPDATE %q: %w", v, err)
		}
		cfg.AutoUpdate = parsed
	}

	var err error
	if cfg.UpdateInterval, err = envDuration("GRYPE_DB_UPDATE_INTERVAL", DefaultUpdateInterval); err != nil {
		return Config{}, err
	}
	if cfg.MaxBuiltAge, err = envDuration("GRYPE_DB_MAX_BUILT_AGE", DefaultMaxBuiltAge); err != nil {
		return Config{}, err
	}
	if cfg.UpdateInterval <= 0 {
		return Config{}, fmt.Errorf("GRYPE_DB_UPDATE_INTERVAL must be positive")
	}
	if cfg.MaxBuiltAge <= 0 {
		return Config{}, fmt.Errorf("GRYPE_DB_MAX_BUILT_AGE must be positive")
	}

	return cfg, nil
}

func (c Config) Redacted() string {
	token := "unset"
	if c.Token != "" {
		token = "set"
	}
	return fmt.Sprintf("addr=%s dbDir=%s autoUpdate=%t updateInterval=%s maxBuiltAge=%s token=%s",
		c.Addr, c.DBDir, c.AutoUpdate, c.UpdateInterval, c.MaxBuiltAge, token)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, v, err)
	}
	return d, nil
}

func defaultDBDir() string {
	info, err := os.Stat(PreferredDBDir)
	if err == nil && info.IsDir() {
		return PreferredDBDir
	}
	return FallbackDBDir
}
