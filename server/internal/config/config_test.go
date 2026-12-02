package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("GRYPE_SERVER_ADDR", "")
	t.Setenv("GRYPE_SERVER_TOKEN", "")
	t.Setenv("GRYPE_DB_DIR", "")
	t.Setenv("GRYPE_DB_AUTO_UPDATE", "")
	t.Setenv("GRYPE_DB_UPDATE_INTERVAL", "")
	t.Setenv("GRYPE_DB_MAX_BUILT_AGE", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Addr != DefaultAddr {
		t.Errorf("Addr = %q, want %q", cfg.Addr, DefaultAddr)
	}
	if !cfg.AutoUpdate {
		t.Error("AutoUpdate = false, want true")
	}
	if cfg.UpdateInterval != DefaultUpdateInterval {
		t.Errorf("UpdateInterval = %s, want %s", cfg.UpdateInterval, DefaultUpdateInterval)
	}
	if cfg.MaxBuiltAge != DefaultMaxBuiltAge {
		t.Errorf("MaxBuiltAge = %s, want %s", cfg.MaxBuiltAge, DefaultMaxBuiltAge)
	}
	if cfg.DBDir != PreferredDBDir && cfg.DBDir != FallbackDBDir {
		t.Errorf("DBDir = %q, want %q or %q", cfg.DBDir, PreferredDBDir, FallbackDBDir)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Setenv("GRYPE_SERVER_ADDR", "127.0.0.1:9090")
	t.Setenv("GRYPE_SERVER_TOKEN", "secret")
	t.Setenv("GRYPE_DB_DIR", "/custom/db")
	t.Setenv("GRYPE_DB_AUTO_UPDATE", "false")
	t.Setenv("GRYPE_DB_UPDATE_INTERVAL", "6h")
	t.Setenv("GRYPE_DB_MAX_BUILT_AGE", "72h")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Addr != "127.0.0.1:9090" || cfg.Token != "secret" || cfg.DBDir != "/custom/db" {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.AutoUpdate {
		t.Error("AutoUpdate = true, want false")
	}
	if cfg.UpdateInterval != 6*time.Hour || cfg.MaxBuiltAge != 72*time.Hour {
		t.Errorf("unexpected durations: %+v", cfg)
	}
	if strings.Contains(cfg.Redacted(), "secret") {
		t.Error("Redacted() leaked the token")
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{"bad bool", map[string]string{"GRYPE_DB_AUTO_UPDATE": "maybe"}},
		{"bad interval", map[string]string{"GRYPE_DB_UPDATE_INTERVAL": "nope"}},
		{"zero interval", map[string]string{"GRYPE_DB_UPDATE_INTERVAL": "0s"}},
		{"bad max age", map[string]string{"GRYPE_DB_MAX_BUILT_AGE": "nope"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for key, value := range tt.env {
				t.Setenv(key, value)
			}
			if _, err := Load(); err == nil {
				t.Fatal("Load() error = nil, want error")
			}
		})
	}
}
