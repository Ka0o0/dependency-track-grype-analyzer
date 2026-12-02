package scan

import (
	"testing"

	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestPackageTypeFromPURLType(t *testing.T) {
	tests := []struct {
		purlType string
		want     syftPkg.Type
	}{
		{"maven", syftPkg.JavaPkg},
		{"npm", syftPkg.NpmPkg},
		{"deb", syftPkg.DebPkg},
		{"apk", syftPkg.ApkPkg},
		{"rpm", syftPkg.RpmPkg},
		{"golang", syftPkg.GoModulePkg},
		{"pypi", syftPkg.PythonPkg},
		{"gem", syftPkg.GemPkg},
		{"cargo", syftPkg.RustPkg},
		{"nuget", syftPkg.DotnetPkg},
		{"composer", syftPkg.PhpComposerPkg},
		{"cocoapods", syftPkg.CocoapodsPkg},
		{"swift", syftPkg.SwiftPkg},
		{"conan", syftPkg.ConanPkg},
		{"hex", syftPkg.HexPkg},
		{"pub", syftPkg.DartPubPkg},
	}
	for _, tt := range tests {
		t.Run(tt.purlType, func(t *testing.T) {
			if got := packageType(tt.purlType, ""); got != tt.want {
				t.Errorf("packageType(%q) = %q, want %q", tt.purlType, got, tt.want)
			}
		})
	}
}

func TestPackageTypeFallsBackToPURL(t *testing.T) {
	purl := "pkg:maven/com.example/app@1.0"
	if got := packageType("library", purl); got != syftPkg.JavaPkg {
		t.Errorf("packageType(library) = %q, want %q", got, syftPkg.JavaPkg)
	}
	if got := packageType("", purl); got != syftPkg.JavaPkg {
		t.Errorf("packageType(empty) = %q, want %q", got, syftPkg.JavaPkg)
	}
}
