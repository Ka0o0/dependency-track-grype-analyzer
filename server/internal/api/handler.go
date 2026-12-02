package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dependencytrack/grype-analyzer/server/internal/db"
	"github.com/dependencytrack/grype-analyzer/server/internal/scan"
)

const MaxBodyBytes = 10 << 20

type Manager interface {
	Scan(ctx context.Context, req scan.Request) (scan.Response, error)
	Status() scan.Status
}

type Handler struct {
	manager Manager
	logger  *slog.Logger
}

func New(manager Manager, token string, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{manager: manager, logger: logger}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/scans", h.handleScans)
	mux.HandleFunc("GET /v1/health", h.handleHealth)
	mux.HandleFunc("GET /v1/db/status", h.handleDBStatus)
	mux.HandleFunc("/v1/scans", methodNotAllowed)
	mux.HandleFunc("/v1/health", methodNotAllowed)
	mux.HandleFunc("/v1/db/status", methodNotAllowed)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})

	return bearerAuth(token, mux)
}

type errorResponse struct {
	Error string `json:"error"`
}

type healthResponse struct {
	Status string           `json:"status"`
	DB     dbStatusResponse `json:"db"`
}

type dbStatusResponse struct {
	SchemaVersion string `json:"schemaVersion"`
	Built         string `json:"built"`
	Age           string `json:"age"`
	Valid         bool   `json:"valid"`
	From          string `json:"from,omitempty"`
	Path          string `json:"path,omitempty"`
	Error         string `json:"error,omitempty"`
}

func (h *Handler) handleScans(w http.ResponseWriter, r *http.Request) {
	var req scan.Request
	if status, message := decodeRequest(w, r, &req); status != 0 {
		writeError(w, status, message)
		return
	}

	resp, err := h.manager.Scan(r.Context(), req)
	if err != nil {
		var validationErr *scan.ValidationError
		switch {
		case errors.As(err, &validationErr):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrNotLoaded):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case errors.Is(err, context.Canceled):
			writeError(w, http.StatusRequestTimeout, "request canceled")
		default:
			h.logger.Error("scan failed", "error", err)
			writeError(w, http.StatusInternalServerError, "scan failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", DB: newDBStatusResponse(h.manager.Status())})
}

func (h *Handler) handleDBStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", DB: newDBStatusResponse(h.manager.Status())})
}

func newDBStatusResponse(s scan.Status) dbStatusResponse {
	built := ""
	if !s.Built.IsZero() {
		built = s.Built.UTC().Format(time.RFC3339)
	}
	age := ""
	if s.Age > 0 {
		age = s.Age.Round(time.Second).String()
	}
	return dbStatusResponse{
		SchemaVersion: s.SchemaVersion,
		Built:         built,
		Age:           age,
		Valid:         s.Valid,
		From:          s.From,
		Path:          s.Path,
		Error:         s.Error,
	}
}

func decodeRequest(w http.ResponseWriter, r *http.Request, dst any) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid JSON request"
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return http.StatusBadRequest, "invalid JSON request"
	}
	return 0, ""
}

func bearerAuth(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	expected := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			unauthorized(w)
			return
		}
		presented := sha256.Sum256([]byte(fields[1]))
		if subtle.ConstantTimeCompare(expected[:], presented[:]) != 1 {
			unauthorized(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

func methodNotAllowed(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", "GET, POST")
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}
