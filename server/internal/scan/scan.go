package scan

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/cpe"
)

type Request struct {
	Packages []Package `json:"packages"`
	OS       *OS       `json:"os,omitempty"`
	Options  Options   `json:"options"`
}

type Package struct {
	BomRef     string            `json:"bomRef,omitempty"`
	PURL       string            `json:"purl"`
	Name       string            `json:"name,omitempty"`
	Version    string            `json:"version,omitempty"`
	Type       string            `json:"type,omitempty"`
	CPE        string            `json:"cpe,omitempty"`
	Epoch      *int              `json:"epoch,omitempty"`
	Upstreams  []Upstream        `json:"upstreams,omitempty"`
	Distro     *Distro           `json:"distro,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

type Upstream struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type Distro struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type OS struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type Options struct {
	IgnoreUnfixed bool `json:"ignoreUnfixed"`
}

type Response struct {
	Findings []Finding `json:"findings"`
}

type Finding struct {
	BomRef          string   `json:"bomRef"`
	VulnerabilityID string   `json:"vulnerabilityId"`
	PURL            string   `json:"purl"`
	Severity        string   `json:"severity"`
	CVSS            []CVSS   `json:"cvss"`
	FixedVersion    string   `json:"fixedVersion"`
	FixState        string   `json:"fixState"`
	Description     string   `json:"description"`
	References      []string `json:"references"`
	CWE             []string `json:"cwe"`
	DataSource      string   `json:"dataSource"`
}

type CVSS struct {
	Version string  `json:"version"`
	Vector  string  `json:"vector"`
	Score   float64 `json:"score"`
	Source  string  `json:"source"`
}

type Status struct {
	SchemaVersion string
	Built         time.Time
	Age           time.Duration
	Valid         bool
	From          string
	Path          string
	Error         string
}

type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

func validationErrorf(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

func (r Request) Validate() error {
	for i, p := range r.Packages {
		if strings.TrimSpace(p.PURL) == "" {
			return validationErrorf("packages[%d].purl is required", i)
		}
		if _, err := packageurl.FromString(p.PURL); err != nil {
			return validationErrorf("packages[%d].purl is invalid: %v", i, err)
		}
		if strings.TrimSpace(p.CPE) != "" {
			if _, err := cpe.New(p.CPE, cpe.DeclaredSource); err != nil {
				return validationErrorf("packages[%d].cpe is invalid: %v", i, err)
			}
		}
		if p.Epoch != nil && *p.Epoch < 0 {
			return validationErrorf("packages[%d].epoch must not be negative", i)
		}
		for j, u := range p.Upstreams {
			if strings.TrimSpace(u.Name) == "" {
				return validationErrorf("packages[%d].upstreams[%d].name is required", i, j)
			}
		}
		if p.Distro != nil && (strings.TrimSpace(p.Distro.Family) == "" || strings.TrimSpace(p.Distro.Name) == "") {
			return validationErrorf("packages[%d].distro.family and distro.name must both be set", i)
		}
	}
	if r.OS != nil && (strings.TrimSpace(r.OS.Family) == "" || strings.TrimSpace(r.OS.Name) == "") {
		return validationErrorf("os.family and os.name must both be set")
	}
	return nil
}

type Provider interface {
	Close() error
}

type LoaderConfig struct {
	DBDir       string
	AutoUpdate  bool
	MaxBuiltAge time.Duration
}

type Loader interface {
	Load(ctx context.Context, cfg LoaderConfig) (Provider, Status, error)
}

type Scanner interface {
	Scan(ctx context.Context, req Request) (Response, error)
}
