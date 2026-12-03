package scan

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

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
				BomRef:     "maven-ref",
				PURL:       "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.18.0",
				Type:       "maven",
				CPE:        "cpe:2.3:a:fasterxml:jackson-databind:2.18.0:*:*:*:*:*:*:*",
				Properties: map[string]string{"aquasecurity:trivy:SrcName": "jackson", "aquasecurity:trivy:SrcVersion": "2.18.0"},
			},
			{
				BomRef: "npm-ref",
				PURL:   "pkg:npm/lodash@4.17.20",
				Type:   "npm",
			},
			{
				BomRef: "deb-ref",
				PURL:   "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12&upstream=openssl@3.0.11",
				Name:   "openssl",
				Type:   "deb",
			},
			{
				BomRef:     "apk-ref",
				PURL:       "pkg:apk/alpine/busybox@1.36.1-r0?distro=alpine-3.20",
				Type:       "apk",
				Properties: map[string]string{"aquasecurity:trivy:SrcName": "busybox", "aquasecurity:trivy:SrcVersion": "1.36.1"},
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

func TestSynthesizePackagesRpmMetadata(t *testing.T) {
	tests := []struct {
		name          string
		purl          string
		wantEpoch     *int
		wantUpstreams []grypePkg.UpstreamPackage
	}{
		{
			name:      "DT source RPM qualifier",
			purl:      "pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64&distro=fedora-45&epoch=1&upstream=kernel-7.3.3-300.fc45.src.rpm",
			wantEpoch: intPtr(1),
			wantUpstreams: []grypePkg.UpstreamPackage{
				{Name: "kernel", Version: "7.3.3-300.fc45"},
			},
		},
		{
			name:      "name-at-version upstream qualifier",
			purl:      "pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64&distro=fedora-45&epoch=1&upstream=kernel@7.3.3-300.fc45",
			wantEpoch: intPtr(1),
			wantUpstreams: []grypePkg.UpstreamPackage{
				{Name: "kernel", Version: "7.3.3-300.fc45"},
			},
		},
		{
			name:          "invalid epoch is ignored",
			purl:          "pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64&distro=fedora-45&epoch=invalid&upstream=kernel-7.3.3-300.fc45.src.rpm",
			wantEpoch:     nil,
			wantUpstreams: []grypePkg.UpstreamPackage{{Name: "kernel", Version: "7.3.3-300.fc45"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := Request{Packages: []Package{{
				BomRef:  "rpm-ref",
				PURL:    tt.purl,
				Name:    "kernel-core",
				Version: "7.3.3-300.fc45",
				Type:    "rpm",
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
			if p.Version != "7.3.3-300.fc45" {
				t.Errorf("version = %q, want %q (epoch is applied by the RPM matcher)", p.Version, "7.3.3-300.fc45")
			}

			metadata, ok := p.Metadata.(grypePkg.RpmMetadata)
			if !ok {
				t.Fatalf("metadata type = %T, want grype/pkg.RpmMetadata", p.Metadata)
			}
			if tt.wantEpoch == nil {
				if metadata.Epoch != nil {
					t.Errorf("epoch = %d, want nil", *metadata.Epoch)
				}
			} else if metadata.Epoch == nil || *metadata.Epoch != *tt.wantEpoch {
				t.Errorf("epoch = %v, want %d", metadata.Epoch, *tt.wantEpoch)
			}

			for _, want := range tt.wantUpstreams {
				if !slices.Contains(p.Upstreams, want) {
					t.Errorf("upstreams = %+v, want to contain %+v", p.Upstreams, want)
				}
			}
			for _, upstream := range p.Upstreams {
				if strings.HasSuffix(upstream.Name, ".src.rpm") {
					t.Errorf("upstream name %q was not parsed into name@version", upstream.Name)
				}
			}
		})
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
