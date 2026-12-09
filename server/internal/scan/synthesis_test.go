package scan

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/anchore/grype/grype/distro"
	grypePkg "github.com/anchore/grype/grype/pkg"
)

var updateGolden = flag.Bool("update", false, "update golden files")

type packageSnapshot struct {
	ID             string   `json:"id"`
	BomRef         string   `json:"bomRef"`
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Type           string   `json:"type"`
	Language       string   `json:"language"`
	PURL           string   `json:"purl"`
	CPEs           []string `json:"cpes"`
	Distro         string   `json:"distro"`
	Upstreams      []string `json:"upstreams"`
	MetadataType   string   `json:"metadataType"`
	JavaGroupID    string   `json:"javaGroupId,omitempty"`
	JavaArtifactID string   `json:"javaArtifactId,omitempty"`
}

func TestSynthesizePackagesGolden(t *testing.T) {
	req := Request{
		Packages: []Package{
			{
				BomRef:    "maven-ref",
				PURL:      "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0",
				Type:      "maven",
				CPE:       "cpe:2.3:a:fasterxml:jackson-databind:2.18.0:*:*:*:*:*:*:*",
				Upstreams: []Upstream{{Name: "jackson", Version: "2.18.0"}},
			},
			{
				BomRef: "npm-ref",
				PURL:   "pkg:npm/lodash@4.17.20",
				Type:   "npm",
			},
			{
				BomRef:    "deb-ref",
				PURL:      "pkg:deb/debian/openssl@3.0.11-1~deb12u1",
				Name:      "openssl",
				Type:      "deb",
				Distro:    &Distro{Family: "debian", Name: "12"},
				Upstreams: []Upstream{{Name: "openssl", Version: "3.0.11"}},
			},
			{
				BomRef:    "apk-ref",
				PURL:      "pkg:apk/alpine/busybox@1.36.1-r0",
				Type:      "apk",
				Distro:    &Distro{Family: "alpine", Name: "3.20"},
				Upstreams: []Upstream{{Name: "busybox", Version: "1.36.1"}},
			},
			{
				BomRef: "duplicate-1",
				PURL:   "pkg:npm/lodash@4.17.20",
			},
			{
				BomRef: "duplicate-2",
				PURL:   "pkg:npm/lodash@4.17.20",
			},
		},
	}

	pkgs, bomRefs, err := synthesizePackages(req)
	if err != nil {
		t.Fatalf("synthesizePackages() error = %v", err)
	}
	snapshots := make([]packageSnapshot, 0, len(pkgs))
	for _, p := range pkgs {
		snapshots = append(snapshots, snapshotPackage(p, bomRefs[p.ID]))
	}

	got, err := json.MarshalIndent(snapshots, "", "  ")
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	got = append(got, '\n')

	path := filepath.Join("testdata", "synthesis.golden.json")
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden file: %v", err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden file: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("synthesis snapshot mismatch (-got +want):\n%s\n--- want ---\n%s", got, want)
	}
}

func TestSynthesizePackagesExplicitRpmMetadata(t *testing.T) {
	req := Request{Packages: []Package{{
		BomRef:    "rpm-ref",
		PURL:      "pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64",
		Name:      "kernel-core",
		Version:   "7.3.3-300.fc45",
		Type:      "rpm",
		Epoch:     intPtr(1),
		Upstreams: []Upstream{{Name: "kernel", Version: "7.3.3-300.fc45"}},
		Distro:    &Distro{Family: "fedora", Name: "45"},
	}}}

	pkgs, bomRefs, err := synthesizePackages(req)
	if err != nil {
		t.Fatalf("synthesizePackages() error = %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("synthesizePackages() returned %d packages, want 1", len(pkgs))
	}

	p := pkgs[0]
	if got := bomRefs[p.ID]; got != "rpm-ref" {
		t.Errorf("bomRef = %q, want %q", got, "rpm-ref")
	}
	metadata, ok := p.Metadata.(grypePkg.RpmMetadata)
	if !ok {
		t.Fatalf("metadata type = %T, want grype/pkg.RpmMetadata", p.Metadata)
	}
	if metadata.Epoch == nil || *metadata.Epoch != 1 {
		t.Errorf("epoch = %v, want 1", metadata.Epoch)
	}
	wantUpstream := grypePkg.UpstreamPackage{Name: "kernel", Version: "7.3.3-300.fc45"}
	if !slices.Contains(p.Upstreams, wantUpstream) {
		t.Errorf("upstreams = %+v, want to contain %+v", p.Upstreams, wantUpstream)
	}
	if p.Distro == nil || p.Distro.Type != "fedora" || p.Distro.Version != "45" {
		t.Errorf("distro = %+v, want fedora 45", p.Distro)
	}
}

func TestSynthesizePackagesUsesExplicitName(t *testing.T) {
	req := Request{Packages: []Package{{
		BomRef:  "go-ref",
		PURL:    "pkg:golang/github.com/hashicorp/consul@1.19.0",
		Name:    "github.com/hashicorp/consul",
		Version: "1.19.0",
		Type:    "golang",
	}}}

	pkgs, _, err := synthesizePackages(req)
	if err != nil {
		t.Fatalf("synthesizePackages() error = %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("synthesizePackages() returned %d packages, want 1", len(pkgs))
	}
	if got, want := pkgs[0].Name, "github.com/hashicorp/consul"; got != want {
		t.Errorf("name = %q, want %q", got, want)
	}
}

func TestSynthesizePackagesDoesNotGenerateCPEs(t *testing.T) {
	req := Request{Packages: []Package{{
		BomRef:  "oci-ref",
		PURL:    "pkg:oci/redis@sha256%3A2afba59292f25f5d1af200496db41bea2c6c816b059f57ae74703a50a03a27d0?repository_url=redis&tag=8.6.1-alpine",
		Name:    "redis",
		Version: "sha256:2afba59292f25f5d1af200496db41bea2c6c816b059f57ae74703a50a03a27d0",
		Type:    "oci",
	}}}

	pkgs, _, err := synthesizePackages(req)
	if err != nil {
		t.Fatalf("synthesizePackages() error = %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("synthesizePackages() returned %d packages, want 1", len(pkgs))
	}
	if len(pkgs[0].CPEs) != 0 {
		t.Errorf("CPEs = %+v, want none", pkgs[0].CPEs)
	}
}

func TestApplyContextDistro(t *testing.T) {
	existing := distro.NewFromNameVersion("debian", "12")
	pkgs := []grypePkg.Package{{Name: "no-distro"}, {Name: "with-distro", Distro: existing}}
	contextDistro := distro.NewFromNameVersion("fedora", "45")

	applyContextDistro(pkgs, contextDistro)

	if pkgs[0].Distro != contextDistro {
		t.Errorf("package without distro got %v, want context distro %v", pkgs[0].Distro, contextDistro)
	}
	if pkgs[1].Distro != existing {
		t.Errorf("package with existing distro got %v, want unchanged %v", pkgs[1].Distro, existing)
	}
}

func intPtr(v int) *int { return &v }

func snapshotPackage(p grypePkg.Package, bomRef string) packageSnapshot {
	s := packageSnapshot{
		ID:           string(p.ID),
		BomRef:       bomRef,
		Name:         p.Name,
		Version:      p.Version,
		Type:         string(p.Type),
		Language:     string(p.Language),
		PURL:         p.PURL,
		CPEs:         make([]string, 0, len(p.CPEs)),
		Upstreams:    make([]string, 0, len(p.Upstreams)),
		MetadataType: fmt.Sprintf("%T", p.Metadata),
	}
	for _, c := range p.CPEs {
		s.CPEs = append(s.CPEs, c.Attributes.BindToFmtString())
	}
	sort.Strings(s.CPEs)
	if p.Distro != nil {
		s.Distro = p.Distro.String()
	}
	for _, u := range p.Upstreams {
		if u.Version == "" {
			s.Upstreams = append(s.Upstreams, u.Name)
		} else {
			s.Upstreams = append(s.Upstreams, u.Name+"@"+u.Version)
		}
	}
	sort.Strings(s.Upstreams)
	if md, ok := p.Metadata.(grypePkg.JavaMetadata); ok {
		s.JavaGroupID = md.PomGroupID
		s.JavaArtifactID = md.PomArtifactID
	}
	return s
}
