package scan

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	v6dist "github.com/anchore/grype/grype/db/v6/distribution"
	v6inst "github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const (
	appName                  = "grype-server"
	defaultUpdateCheckPeriod = 2 * time.Hour
)

// appVersion identifies this build to the Grype DB distribution service.
// Release builds override it via -ldflags "-X <pkg>.appVersion=<version>";
// the default only applies to un-stamped builds (go run, plain go build).
var appVersion = "dev"

type grypeLoader struct{}

func NewLoader() Loader { return grypeLoader{} }

func (grypeLoader) Load(ctx context.Context, cfg LoaderConfig) (Provider, Status, error) {
	if err := ctx.Err(); err != nil {
		return nil, Status{}, err
	}

	id := clio.Identification{Name: appName, Version: appVersion}
	distCfg := v6dist.DefaultConfig()
	distCfg.ID = id
	// Surface DB download failures as errors instead of letting grype swallow
	// them (its internal logger discards output, which left only a cryptic
	// "database does not exist" behind).
	distCfg.RequireUpdateCheck = true

	installCfg := v6inst.DefaultConfig(id)
	installCfg.DBRootDir = cfg.DBDir
	installCfg.ValidateAge = true
	installCfg.ValidateChecksum = true
	installCfg.MaxAllowedBuiltAge = cfg.MaxBuiltAge
	installCfg.UpdateCheckMaxFrequency = defaultUpdateCheckPeriod

	vp, providerStatus, err := grype.LoadVulnerabilityDB(distCfg, installCfg, cfg.AutoUpdate)
	if err != nil {
		return nil, Status{}, fmt.Errorf("load grype vulnerability DB: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = vp.Close()
		return nil, Status{}, err
	}

	return &grypeProvider{Provider: vp}, statusFromProviderStatus(providerStatus), nil
}

type grypeProvider struct {
	vulnerability.Provider
}

func (p *grypeProvider) Close() error {
	if p == nil || p.Provider == nil {
		return nil
	}
	return p.Provider.Close()
}

func statusFromProviderStatus(s *vulnerability.ProviderStatus) Status {
	if s == nil {
		return Status{Valid: false, Error: "database status unavailable"}
	}
	out := Status{
		SchemaVersion: s.SchemaVersion,
		Built:         s.Built,
		From:          s.From,
		Path:          s.Path,
		Valid:         s.Error == nil,
	}
	if s.Error != nil {
		out.Error = s.Error.Error()
	}
	if !s.Built.IsZero() {
		out.Age = time.Since(s.Built)
		if out.Age < 0 {
			out.Age = 0
		}
	}
	return out
}

type grypeScanner struct {
	provider vulnerability.Provider
	matchers []match.Matcher
}

func NewScanner(provider Provider) (Scanner, error) {
	gp, ok := provider.(*grypeProvider)
	if !ok || gp.Provider == nil {
		return nil, fmt.Errorf("unsupported vulnerability provider %T", provider)
	}
	return &grypeScanner{
		provider: gp.Provider,
		matchers: matcher.NewDefaultMatchers(matcher.Config{}),
	}, nil
}

func (s *grypeScanner) Scan(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	if err := req.Validate(); err != nil {
		return Response{}, err
	}

	pkgs, bomRefs, err := synthesizePackages(req)
	if err != nil {
		return Response{}, err
	}

	var pkgContext grypePkg.Context
	if req.OS != nil {
		pkgContext.Distro = distro.NewFromNameVersion(req.OS.Family, req.OS.Name)
	}

	vm := grype.VulnerabilityMatcher{
		VulnerabilityProvider: s.provider,
		Matchers:              s.matchers,
	}
	matches, _, err := vm.FindMatchesContext(ctx, pkgs, pkgContext)
	if err != nil {
		return Response{}, fmt.Errorf("find matches: %w", err)
	}

	return Response{Findings: mapMatches(matches, bomRefs, req.Options.IgnoreUnfixed)}, nil
}

func synthesizePackages(req Request) ([]grypePkg.Package, map[grypePkg.ID]string, error) {
	syftPkgs := make([]syftPkg.Package, 0, len(req.Packages))
	for i, p := range req.Packages {
		purl, err := packageurl.FromString(p.PURL)
		if err != nil {
			return nil, nil, validationErrorf("packages[%d].purl is invalid: %v", i, err)
		}

		name := p.Name
		if name == "" {
			name = purl.Name
		}
		version := p.Version
		if version == "" {
			version = purl.Version
		}
		pkgType := packageType(p.Type, p.PURL)
		language := syftPkg.LanguageFromPURL(p.PURL)
		if language == syftPkg.UnknownLanguage {
			language = syftPkg.LanguageByName(string(pkgType))
		}

		sp := syftPkg.Package{
			Name:     name,
			Version:  version,
			Type:     pkgType,
			Language: language,
			PURL:     p.PURL,
		}
		if pkgType == syftPkg.JavaPkg && purl.Namespace != "" && purl.Name != "" {
			sp.Metadata = syftPkg.JavaArchive{
				PomProperties: &syftPkg.JavaPomProperties{
					GroupID:    purl.Namespace,
					ArtifactID: purl.Name,
					Version:    purl.Version,
				},
			}
		}
		if pkgType == syftPkg.RpmPkg {
			sp.Metadata = rpmMetadataFromPURL(purl)
		}
		if strings.TrimSpace(p.CPE) != "" {
			declared, err := cpe.New(p.CPE, cpe.DeclaredSource)
			if err != nil {
				return nil, nil, validationErrorf("packages[%d].cpe is invalid: %v", i, err)
			}
			sp.CPEs = append(sp.CPEs, declared)
		}

		// A synthetic ID keeps duplicate PURLs distinct so every bomRef is echoed back.
		sp.OverrideID(artifact.ID(fmt.Sprintf("grype-server-%d", i)))
		syftPkgs = append(syftPkgs, sp)
	}

	synthesized := grypePkg.FromPackages(syftPkgs, nil, grypePkg.SynthesisConfig{GenerateMissingCPEs: true})
	if len(synthesized) != len(req.Packages) {
		return nil, nil, fmt.Errorf("package synthesis returned %d packages for %d inputs", len(synthesized), len(req.Packages))
	}

	bomRefs := make(map[grypePkg.ID]string, len(synthesized))
	out := make([]grypePkg.Package, 0, len(synthesized))
	for i, p := range synthesized {
		applyPURLDetails(p, req.Packages[i])
		applyProperties(p, req.Packages[i].Properties)
		bomRefs[p.ID] = req.Packages[i].BomRef
		out = append(out, *p)
	}
	return out, bomRefs, nil
}

// packageType maps the PURL type supplied by the plugin to the syft package type.
// CycloneDX component-type strings are accepted for compatibility and fall back to the PURL.
func packageType(requestedType, purl string) syftPkg.Type {
	switch strings.ToLower(strings.TrimSpace(requestedType)) {
	case "", "library", "framework", "application", "container", "file", "firmware", "operating-system", "os", "device", "unknown":
		return syftPkg.TypeFromPURL(purl)
	case "apk", "alpine":
		return syftPkg.ApkPkg
	case "deb", "debian":
		return syftPkg.DebPkg
	case "rpm", "redhat":
		return syftPkg.RpmPkg
	case "maven", "java", "java-archive":
		return syftPkg.JavaPkg
	case "npm", "javascript", "nodejs":
		return syftPkg.NpmPkg
	case "pypi", "python":
		return syftPkg.PythonPkg
	case "golang", "go-module", "go":
		return syftPkg.GoModulePkg
	case "nuget", "dotnet":
		return syftPkg.DotnetPkg
	case "gem", "rubygems":
		return syftPkg.GemPkg
	case "cargo", "rust", "crate", "rust-crate":
		return syftPkg.RustPkg
	case "composer", "php", "php-composer":
		return syftPkg.PhpComposerPkg
	case "cocoapods", "pod":
		return syftPkg.CocoapodsPkg
	case "swift":
		return syftPkg.SwiftPkg
	case "conan":
		return syftPkg.ConanPkg
	case "hex":
		return syftPkg.HexPkg
	case "pub", "dart-pub":
		return syftPkg.DartPubPkg
	}
	if t := syftPkg.TypeByName(strings.ToLower(strings.TrimSpace(requestedType))); t != syftPkg.UnknownPkg {
		return t
	}
	return syftPkg.TypeFromPURL(purl)
}

func rpmMetadataFromPURL(purl packageurl.PackageURL) syftPkg.RpmDBEntry {
	metadata := syftPkg.RpmDBEntry{}
	for _, q := range purl.Qualifiers {
		switch q.Key {
		case syftPkg.PURLQualifierEpoch:
			if epoch, err := strconv.Atoi(q.Value); err == nil {
				metadata.Epoch = &epoch
			}
		case syftPkg.PURLQualifierArch:
			metadata.Arch = q.Value
		case syftPkg.PURLQualifierUpstream:
			if strings.HasSuffix(q.Value, ".src.rpm") {
				metadata.SourceRpm = q.Value
			}
		}
	}
	return metadata
}

func applyPURLDetails(p *grypePkg.Package, req Package) {
	purl, err := packageurl.FromString(req.PURL)
	if err != nil {
		return
	}
	for _, q := range purl.Qualifiers {
		switch q.Key {
		case syftPkg.PURLQualifierDistro:
			name, version := distro.ParseDistroString(q.Value)
			if name != "" {
				p.Distro = distro.NewFromNameVersion(name, version)
			}
		case syftPkg.PURLQualifierUpstream:
			// RPM source RPMs are converted to upstream packages by grypePkg.FromPackages.
			if p.Type != syftPkg.RpmPkg || !strings.HasSuffix(q.Value, ".src.rpm") {
				addUpstream(p, q.Value)
			}
		}
	}
}

func applyProperties(p *grypePkg.Package, properties map[string]string) {
	if srcName := properties["aquasecurity:trivy:SrcName"]; srcName != "" {
		upstream := srcName
		if srcVersion := properties["aquasecurity:trivy:SrcVersion"]; srcVersion != "" {
			upstream += "@" + srcVersion
		}
		addUpstream(p, upstream)
	}
	if upstream := properties["grype:upstream"]; upstream != "" {
		addUpstream(p, upstream)
	}
	if d := properties["grype:distro"]; d != "" {
		name, version := distro.ParseDistroString(d)
		if name != "" {
			p.Distro = distro.NewFromNameVersion(name, version)
		}
	}
}

func addUpstream(p *grypePkg.Package, value string) {
	name, version, _ := strings.Cut(strings.TrimSpace(value), "@")
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" {
		return
	}
	for _, u := range p.Upstreams {
		if u.Name == name && u.Version == version {
			return
		}
	}
	p.Upstreams = append(p.Upstreams, grypePkg.UpstreamPackage{Name: name, Version: version})
}

func mapMatches(matches *match.Matches, bomRefs map[grypePkg.ID]string, ignoreUnfixed bool) []Finding {
	findings := make([]Finding, 0)
	if matches == nil {
		return findings
	}
	for m := range matches.Enumerate() {
		if ignoreUnfixed && isUnfixed(m.Vulnerability.Fix) {
			continue
		}
		findings = append(findings, mapMatch(m, bomRefs))
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].VulnerabilityID != findings[j].VulnerabilityID {
			return findings[i].VulnerabilityID < findings[j].VulnerabilityID
		}
		return findings[i].BomRef < findings[j].BomRef
	})
	return findings
}

func mapMatch(m match.Match, bomRefs map[grypePkg.ID]string) Finding {
	metadata := m.Vulnerability.Metadata
	f := Finding{
		BomRef:          bomRefs[m.Package.ID],
		VulnerabilityID: m.Vulnerability.ID,
		PURL:            m.Package.PURL,
		Severity:        "Unknown",
		CVSS:            make([]CVSS, 0),
		FixState:        string(m.Vulnerability.Fix.State),
		References:      make([]string, 0),
		CWE:             make([]string, 0),
	}
	if len(m.Vulnerability.Fix.Versions) > 0 {
		f.FixedVersion = m.Vulnerability.Fix.Versions[0]
	}
	if metadata == nil {
		return f
	}

	f.Severity = normalizeSeverity(metadata.Severity)
	f.Description = metadata.Description
	f.DataSource = metadata.DataSource
	for _, score := range metadata.Cvss {
		f.CVSS = append(f.CVSS, CVSS{
			Version: score.Version,
			Vector:  score.Vector,
			Score:   score.Metrics.BaseScore,
			Source:  score.Source,
		})
	}
	for _, url := range metadata.URLs {
		f.References = appendUnique(f.References, url)
	}
	for _, advisory := range m.Vulnerability.Advisories {
		if advisory.Link != "" {
			f.References = appendUnique(f.References, advisory.Link)
		}
	}
	for _, cwe := range metadata.CWEs {
		if cwe.CWE != "" {
			f.CWE = appendUnique(f.CWE, cwe.CWE)
		}
	}
	return f
}

func normalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "Critical"
	case "high", "important":
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low":
		return "Low"
	case "negligible":
		return "Negligible"
	case "info", "informational":
		return "Info"
	default:
		if severity == "" {
			return "Unknown"
		}
		return severity
	}
}

func isUnfixed(fix vulnerability.Fix) bool {
	if len(fix.Versions) > 0 {
		return false
	}
	switch fix.State {
	case vulnerability.FixStateNotFixed, vulnerability.FixStateWontFix, "":
		return true
	default:
		return false
	}
}

func appendUnique(values []string, value string) []string {
	if slices.Contains(values, value) {
		return values
	}
	return append(values, value)
}
