package scan

import (
	"errors"
	"testing"
)

func TestRequestValidate(t *testing.T) {
	tests := []struct {
		name    string
		req     Request
		wantErr bool
	}{
		{
			name: "valid",
			req: Request{
				Packages: []Package{{PURL: "pkg:maven/example/app@1.0", CPE: "cpe:2.3:a:example:app:1.0:*:*:*:*:*:*:*"}},
				OS:       &OS{Family: "alpine", Name: "3.20"},
			},
		},
		{name: "empty", req: Request{}},
		{name: "missing purl", req: Request{Packages: []Package{{Name: "app"}}}, wantErr: true},
		{name: "invalid purl", req: Request{Packages: []Package{{PURL: "pkg:bad"}}}, wantErr: true},
		{name: "invalid cpe", req: Request{Packages: []Package{{PURL: "pkg:npm/app@1.0", CPE: "not-a-cpe"}}}, wantErr: true},
		{name: "partial os", req: Request{OS: &OS{Family: "alpine"}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if tt.wantErr {
				var validationErr *ValidationError
				if !errors.As(err, &validationErr) {
					t.Fatalf("Validate() error = %v, want ValidationError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}
