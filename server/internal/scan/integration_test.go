//go:build integration

package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dependencytrack/grype-analyzer/server/internal/config"
)

func TestIntegrationScanWithRealDB(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := os.MkdirAll(cfg.DBDir, 0o700); err != nil {
		t.Fatalf("create DB dir: %v", err)
	}

	ctx := context.Background()
	provider, status, err := NewLoader().Load(ctx, LoaderConfig{
		DBDir:       cfg.DBDir,
		AutoUpdate:  cfg.AutoUpdate,
		MaxBuiltAge: cfg.MaxBuiltAge,
	})
	if err != nil {
		t.Fatalf("load DB: %v", err)
	}
	defer provider.Close()
	t.Logf("DB status: schemaVersion=%s built=%s valid=%t", status.SchemaVersion, status.Built, status.Valid)

	scanner, err := NewScanner(provider)
	if err != nil {
		t.Fatalf("create scanner: %v", err)
	}

	data, err := os.ReadFile(filepath.Join("testdata", "scan-request.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var req Request
	if err := json.Unmarshal(data, &req); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("validate fixture: %v", err)
	}

	resp, err := scanner.Scan(ctx, req)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if resp.Findings == nil {
		t.Fatal("findings is nil, want empty or populated slice")
	}
	t.Logf("found %d findings", len(resp.Findings))
}
