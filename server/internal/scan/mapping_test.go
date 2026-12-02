package scan

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
)

func TestMapMatches(t *testing.T) {
	fixed := match.Match{
		Package: grypePkg.Package{ID: "grype-server-0", PURL: "pkg:maven/example/app@1.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-1000", Namespace: "nvd:cpe"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{"1.0.1"}},
			Advisories: []vulnerability.Advisory{
				{ID: "GHSA-xxxx", Link: "https://example.test/advisory"},
			},
			Metadata: &vulnerability.Metadata{
				Severity:    "high",
				DataSource:  "https://example.test/source",
				URLs:        []string{"https://example.test/ref", "https://example.test/advisory"},
				Description: "A serious issue",
				Cvss: []vulnerability.Cvss{{
					Source:  "nvd",
					Type:    "CVSS_V3",
					Version: "3.1",
					Vector:  "CVSS:3.1/AV:N/AC:L",
					Metrics: vulnerability.CvssMetrics{BaseScore: 7.5},
				}},
				CWEs: []vulnerability.CWE{{CWE: "CWE-502"}, {CWE: "CWE-502"}},
			},
		},
	}
	notFixed := match.Match{
		Package: grypePkg.Package{ID: "grype-server-1", PURL: "pkg:npm/example@1.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-2000"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateNotFixed},
			Metadata:  &vulnerability.Metadata{Severity: "medium"},
		},
	}
	wontFix := match.Match{
		Package: grypePkg.Package{ID: "grype-server-2", PURL: "pkg:npm/example@2.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-3000"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateWontFix},
		},
	}
	emptyState := match.Match{
		Package: grypePkg.Package{ID: "grype-server-3", PURL: "pkg:npm/example@3.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-4000"},
		},
	}
	unknownState := match.Match{
		Package: grypePkg.Package{ID: "grype-server-4", PURL: "pkg:npm/example@4.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-5000"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateUnknown},
		},
	}
	notFixedWithVersion := match.Match{
		Package: grypePkg.Package{ID: "grype-server-5", PURL: "pkg:npm/example@5.0"},
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2024-6000"},
			Fix:       vulnerability.Fix{State: vulnerability.FixStateNotFixed, Versions: []string{"5.1"}},
		},
	}

	matches := match.NewMatches(fixed, notFixed, wontFix, emptyState, unknownState, notFixedWithVersion)
	bomRefs := map[grypePkg.ID]string{
		"grype-server-0": "ref-0",
		"grype-server-1": "ref-1",
		"grype-server-2": "ref-2",
		"grype-server-3": "ref-3",
		"grype-server-4": "ref-4",
		"grype-server-5": "ref-5",
	}

	all := mapMatches(&matches, bomRefs, false)
	if len(all) != 6 {
		t.Fatalf("findings = %d, want 6", len(all))
	}
	if all[0].VulnerabilityID != "CVE-2024-1000" {
		t.Errorf("findings are not sorted: %+v", all)
	}
	f := all[0]
	if f.BomRef != "ref-0" || f.PURL != "pkg:maven/example/app@1.0" || f.Severity != "High" {
		t.Errorf("unexpected finding identity: %+v", f)
	}
	if f.FixedVersion != "1.0.1" || f.FixState != "fixed" || f.DataSource != "https://example.test/source" {
		t.Errorf("unexpected fix/data source: %+v", f)
	}
	if len(f.CVSS) != 1 || f.CVSS[0].Version != "3.1" || f.CVSS[0].Score != 7.5 || f.CVSS[0].Source != "nvd" {
		t.Errorf("unexpected CVSS: %+v", f.CVSS)
	}
	if len(f.References) != 2 || f.References[0] != "https://example.test/ref" || f.References[1] != "https://example.test/advisory" {
		t.Errorf("unexpected references: %+v", f.References)
	}
	if len(f.CWE) != 1 || f.CWE[0] != "CWE-502" {
		t.Errorf("unexpected CWEs: %+v", f.CWE)
	}

	filtered := mapMatches(&matches, bomRefs, true)
	got := make(map[string]bool, len(filtered))
	for _, finding := range filtered {
		got[finding.VulnerabilityID] = true
	}
	for _, id := range []string{"CVE-2024-2000", "CVE-2024-3000", "CVE-2024-4000"} {
		if got[id] {
			t.Errorf("%s should have been filtered", id)
		}
	}
	for _, id := range []string{"CVE-2024-1000", "CVE-2024-5000", "CVE-2024-6000"} {
		if !got[id] {
			t.Errorf("%s should have been kept", id)
		}
	}
}

func TestMapMatchesNil(t *testing.T) {
	if got := mapMatches(nil, nil, false); got == nil || len(got) != 0 {
		t.Errorf("mapMatches(nil) = %#v, want empty non-nil slice", got)
	}
}
