package db

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dependencytrack/grype-analyzer/server/internal/scan"
)

type fakeProvider struct {
	name       string
	closeCount atomic.Int32
}

func (p *fakeProvider) Close() error {
	p.closeCount.Add(1)
	return nil
}

type fakeScanner struct {
	provider *fakeProvider
}

func (s *fakeScanner) Scan(context.Context, scan.Request) (scan.Response, error) {
	return scan.Response{Findings: []scan.Finding{{VulnerabilityID: s.provider.name}}}, nil
}

type fakeLoader struct {
	mu      sync.Mutex
	results []loadResult
	calls   int
}

type loadResult struct {
	provider scan.Provider
	status   scan.Status
	err      error
}

func (l *fakeLoader) Load(context.Context, scan.LoaderConfig) (scan.Provider, scan.Status, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls >= len(l.results) {
		return nil, scan.Status{}, errors.New("no more load results")
	}
	result := l.results[l.calls]
	l.calls++
	return result.provider, result.status, result.err
}

func TestManagerSwapsProviderAndClosesOldOne(t *testing.T) {
	first := &fakeProvider{name: "first"}
	second := &fakeProvider{name: "second"}
	loader := &fakeLoader{results: []loadResult{
		{provider: first, status: scan.Status{SchemaVersion: "6", Built: time.Now().Add(-time.Hour), Valid: true}},
		{provider: second, status: scan.Status{SchemaVersion: "6", Built: time.Now().Add(-30 * time.Minute), Valid: true}},
	}}
	factory := func(p scan.Provider) (scan.Scanner, error) {
		return &fakeScanner{provider: p.(*fakeProvider)}, nil
	}

	m, err := New(context.Background(), Config{
		Loader:         loader,
		ScannerFactory: factory,
		AutoUpdate:     false,
		CloseGrace:     10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer m.Close()

	resp, err := m.Scan(context.Background(), scan.Request{})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].VulnerabilityID != "first" {
		t.Fatalf("unexpected findings before refresh: %+v", resp.Findings)
	}

	if err := m.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	resp, err = m.Scan(context.Background(), scan.Request{})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].VulnerabilityID != "second" {
		t.Fatalf("unexpected findings after refresh: %+v", resp.Findings)
	}

	deadline := time.Now().Add(time.Second)
	for first.closeCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if first.closeCount.Load() != 1 {
		t.Errorf("old provider close count = %d, want 1", first.closeCount.Load())
	}
	if second.closeCount.Load() != 0 {
		t.Errorf("new provider closed too early: %d", second.closeCount.Load())
	}

	status := m.Status()
	if !status.Valid || status.SchemaVersion != "6" || status.Age <= 0 {
		t.Errorf("unexpected status: %+v", status)
	}
}

func TestManagerRefreshFailureKeepsCurrentProvider(t *testing.T) {
	first := &fakeProvider{name: "first"}
	loader := &fakeLoader{results: []loadResult{
		{provider: first, status: scan.Status{Valid: true}},
		{err: errors.New("download failed")},
	}}
	factory := func(p scan.Provider) (scan.Scanner, error) {
		return &fakeScanner{provider: p.(*fakeProvider)}, nil
	}

	m, err := New(context.Background(), Config{Loader: loader, ScannerFactory: factory, AutoUpdate: false})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer m.Close()

	if err := m.Refresh(context.Background()); err == nil {
		t.Fatal("Refresh() error = nil, want error")
	}
	resp, err := m.Scan(context.Background(), scan.Request{})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].VulnerabilityID != "first" {
		t.Fatalf("unexpected findings after failed refresh: %+v", resp.Findings)
	}
	if first.closeCount.Load() != 0 {
		t.Errorf("current provider was closed: %d", first.closeCount.Load())
	}
}
