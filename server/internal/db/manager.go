package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"sync"
	"time"

	"github.com/dependencytrack/grype-analyzer/server/internal/scan"
)

const (
	defaultUpdateInterval = 24 * time.Hour
	defaultCloseGrace     = 30 * time.Second
)

var ErrNotLoaded = errors.New("vulnerability database is not loaded")

type Config struct {
	Loader         scan.Loader
	ScannerFactory func(scan.Provider) (scan.Scanner, error)
	DBDir          string
	AutoUpdate     bool
	UpdateInterval time.Duration
	MaxBuiltAge    time.Duration
	CloseGrace     time.Duration
	Logger         *slog.Logger
}

type Manager struct {
	cfg       Config
	logger    *slog.Logger
	cancel    context.CancelFunc
	closeOnce sync.Once

	refreshMu sync.Mutex
	mu        sync.RWMutex
	provider  scan.Provider
	scanner   scan.Scanner
	status    scan.Status
}

func New(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Loader == nil {
		cfg.Loader = scan.NewLoader()
	}
	if cfg.ScannerFactory == nil {
		cfg.ScannerFactory = scan.NewScanner
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.UpdateInterval <= 0 {
		cfg.UpdateInterval = defaultUpdateInterval
	}
	if cfg.CloseGrace <= 0 {
		cfg.CloseGrace = defaultCloseGrace
	}

	runCtx, cancel := context.WithCancel(context.Background())
	m := &Manager{cfg: cfg, logger: cfg.Logger, cancel: cancel}
	if err := m.Refresh(ctx); err != nil {
		cancel()
		return nil, err
	}
	if cfg.AutoUpdate {
		go m.run(runCtx)
	}
	return m, nil
}

func (m *Manager) Scan(ctx context.Context, req scan.Request) (scan.Response, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.scanner == nil {
		return scan.Response{}, ErrNotLoaded
	}
	return m.scanner.Scan(ctx, req)
}

func (m *Manager) Status() scan.Status {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s := m.status
	if !s.Built.IsZero() {
		s.Age = time.Since(s.Built)
		if s.Age < 0 {
			s.Age = 0
		}
	}
	if m.scanner == nil && s.Error == "" {
		s.Error = ErrNotLoaded.Error()
		s.Valid = false
	}
	return s
}

func (m *Manager) Refresh(ctx context.Context) error {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}

	provider, status, err := m.cfg.Loader.Load(ctx, scan.LoaderConfig{
		DBDir:       m.cfg.DBDir,
		AutoUpdate:  m.cfg.AutoUpdate,
		MaxBuiltAge: m.cfg.MaxBuiltAge,
	})
	if err != nil {
		return fmt.Errorf("refresh vulnerability DB: %w", err)
	}
	scanner, err := m.cfg.ScannerFactory(provider)
	if err != nil {
		_ = provider.Close()
		return fmt.Errorf("create scanner: %w", err)
	}

	m.mu.Lock()
	old := m.provider
	m.provider = provider
	m.scanner = scanner
	m.status = status
	m.mu.Unlock()

	if old != nil {
		m.closeAfterGrace(old)
	}
	m.logger.Info("vulnerability DB ready",
		"schemaVersion", status.SchemaVersion,
		"built", status.Built.Format(time.RFC3339),
		"valid", status.Valid,
	)
	return nil
}

func (m *Manager) Close() error {
	var closeErr error
	m.closeOnce.Do(func() {
		m.cancel()
		m.refreshMu.Lock()
		defer m.refreshMu.Unlock()

		m.mu.Lock()
		provider := m.provider
		m.provider = nil
		m.scanner = nil
		m.mu.Unlock()

		if provider != nil {
			closeErr = provider.Close()
			if closeErr != nil {
				m.logger.Warn("unable to close vulnerability DB", "error", closeErr)
			}
		}
	})
	return closeErr
}

func (m *Manager) run(ctx context.Context) {
	for {
		timer := time.NewTimer(m.nextDelay())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		if err := m.Refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			m.logger.Error("vulnerability DB refresh failed", "error", err)
		}
	}
}

func (m *Manager) nextDelay() time.Duration {
	jitter := time.Duration(rand.Int63n(int64(m.cfg.UpdateInterval/10) + 1))
	return m.cfg.UpdateInterval + jitter
}

func (m *Manager) closeAfterGrace(provider scan.Provider) {
	if m.cfg.CloseGrace <= 0 {
		m.closeProvider(provider)
		return
	}
	time.AfterFunc(m.cfg.CloseGrace, func() { m.closeProvider(provider) })
}

func (m *Manager) closeProvider(provider scan.Provider) {
	if err := provider.Close(); err != nil {
		m.logger.Warn("unable to close replaced vulnerability DB", "error", err)
	}
}
