package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dependencytrack/grype-analyzer/server/internal/scan"
)

type fakeManager struct {
	req    scan.Request
	resp   scan.Response
	err    error
	status scan.Status
}

func (m *fakeManager) Scan(_ context.Context, req scan.Request) (scan.Response, error) {
	m.req = req
	if err := req.Validate(); err != nil {
		return scan.Response{}, err
	}
	return m.resp, m.err
}

func (m *fakeManager) Status() scan.Status { return m.status }

func TestScanHandler(t *testing.T) {
	manager := &fakeManager{resp: scan.Response{Findings: []scan.Finding{{
		BomRef:          "ref-1",
		VulnerabilityID: "CVE-2024-1234",
		PURL:            "pkg:maven/example/app@1.0",
		Severity:        "High",
		CVSS:            []scan.CVSS{{Version: "3.1", Vector: "CVSS:3.1/AV:N", Score: 7.5, Source: "nvd"}},
		FixedVersion:    "1.0.1",
		FixState:        "fixed",
		Description:     "desc",
		References:      []string{"https://example.test/advisory"},
		CWE:             []string{"CWE-502"},
		DataSource:      "https://example.test",
	}}}}
	handler := New(manager, "", nil)

	body := `{"packages":[{"bomRef":"ref-1","purl":"pkg:maven/example/app@1.0","name":"app","version":"1.0","type":"maven"}],"os":{"family":"alpine","name":"3.20"},"options":{"ignoreUnfixed":true}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if manager.req.Options.IgnoreUnfixed != true || manager.req.OS == nil || manager.req.OS.Family != "alpine" {
		t.Errorf("request was not decoded correctly: %+v", manager.req)
	}
	if len(manager.req.Packages) != 1 || manager.req.Packages[0].BomRef != "ref-1" {
		t.Errorf("packages were not decoded correctly: %+v", manager.req.Packages)
	}

	var payload struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(payload.Findings))
	}
	for _, key := range []string{"bomRef", "vulnerabilityId", "purl", "severity", "cvss", "fixedVersion", "fixState", "description", "references", "cwe", "dataSource"} {
		if _, ok := payload.Findings[0][key]; !ok {
			t.Errorf("finding is missing %q: %v", key, payload.Findings[0])
		}
	}
}

func TestScanHandlerValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"invalid JSON", `{"packages":`},
		{"missing purl", `{"packages":[{"name":"app"}]}`},
		{"invalid purl", `{"packages":[{"purl":"not-a-purl"}]}`},
		{"partial os", `{"packages":[],"os":{"family":"alpine"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := New(&fakeManager{}, "", nil)
			req := httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(tt.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body = %s", rec.Code, rec.Body.String())
			}
			var payload map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if payload["error"] == "" {
				t.Error("error response is missing error field")
			}
		})
	}
}

func TestScanHandlerBodyLimit(t *testing.T) {
	handler := New(&fakeManager{}, "", nil)
	body := `{"packages":[{"purl":"` + strings.Repeat("a", MaxBodyBytes) + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body = %s", rec.Code, rec.Body.String())
	}
}

func TestBearerAuth(t *testing.T) {
	manager := &fakeManager{resp: scan.Response{Findings: []scan.Finding{}}}
	handler := New(manager, "secret", nil)

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "Bearer wrong", http.StatusUnauthorized},
		{"malformed", "secret", http.StatusUnauthorized},
		{"valid", "Bearer secret", http.StatusOK},
		{"case-insensitive scheme", "bearer secret", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/scans", strings.NewReader(`{"packages":[]}`))
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == http.StatusUnauthorized {
				if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
					t.Errorf("WWW-Authenticate = %q, want Bearer", got)
				}
				var payload map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["error"] == "" {
					t.Errorf("unexpected error body: %s", rec.Body.String())
				}
			}
		})
	}
}

func TestStatusEndpoints(t *testing.T) {
	built := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	manager := &fakeManager{status: scan.Status{
		SchemaVersion: "6",
		Built:         built,
		Age:           2 * time.Hour,
		Valid:         true,
		From:          "https://example.test/db",
		Path:          "/var/lib/grype-db/6",
	}}
	handler := New(manager, "", nil)

	for _, path := range []string{"/v1/health", "/v1/db/status"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var payload struct {
				Status string           `json:"status"`
				DB     dbStatusResponse `json:"db"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if payload.Status != "ok" || !payload.DB.Valid || payload.DB.SchemaVersion != "6" {
				t.Errorf("unexpected payload: %+v", payload)
			}
			if payload.DB.Built != "2026-12-02T10:00:00Z" || payload.DB.Age != "2h0m0s" {
				t.Errorf("unexpected built/age: %+v", payload.DB)
			}
		})
	}
}

func TestMethodNotAllowedAndNotFoundAreJSON(t *testing.T) {
	handler := New(&fakeManager{}, "", nil)
	for _, tt := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/v1/scans", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/health", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/unknown", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tt.method, tt.path, bytes.NewReader(nil))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tt.want {
			t.Errorf("%s %s status = %d, want %d", tt.method, tt.path, rec.Code, tt.want)
		}
		var payload map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["error"] == "" {
			t.Errorf("%s %s unexpected body: %s", tt.method, tt.path, rec.Body.String())
		}
	}
}
