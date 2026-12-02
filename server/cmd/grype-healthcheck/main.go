package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type healthResponse struct {
	Status string `json:"status"`
	DB     struct {
		Valid bool `json:"valid"`
	} `json:"db"`
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check() error {
	url := healthURL()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create health request: %w", err)
	}
	if token := os.Getenv("GRYPE_SERVER_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("health request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("read health response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var payload healthResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("decode health response: %w", err)
	}
	if payload.Status != "ok" || !payload.DB.Valid {
		return fmt.Errorf("unhealthy response: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

func healthURL() string {
	if url := os.Getenv("GRYPE_HEALTHCHECK_URL"); url != "" {
		return strings.TrimRight(url, "/") + "/v1/health"
	}

	addr := os.Getenv("GRYPE_SERVER_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/") + "/v1/health"
	}

	host := addr
	if strings.HasPrefix(host, ":") {
		host = "127.0.0.1" + host
	}
	host = strings.Replace(host, "0.0.0.0:", "127.0.0.1:", 1)
	host = strings.Replace(host, "[::]:", "127.0.0.1:", 1)
	return "http://" + host + "/v1/health"
}
