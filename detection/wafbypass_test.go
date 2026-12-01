package detection

import (
	"strings"
	"testing"
)

func TestEveryWAFHasBypassSet(t *testing.T) {
	for _, sig := range WAFSignatures {
		name := sig.Name
		techniques := WAFBypassTechniques(name)
		if len(techniques) == 0 {
			t.Fatalf("no bypass techniques for %q", name)
		}
		for _, technique := range techniques {
			if technique.Key == "" || technique.Name == "" || len(technique.Payloads) == 0 {
				t.Fatalf("incomplete technique for %q: %+v", name, technique)
			}
		}
	}
	if len(GenericBypassTechniques()) == 0 {
		t.Fatal("generic bypass set is empty")
	}
}

func TestNewWAFSignatureDetection(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		want    string
	}{
		{"azure", 200, map[string]string{"x-azure-ref": "abc"}, "", "Azure WAF / Front Door"},
		{"sigsci", 200, map[string]string{"x-sigsci-requestid": "abc"}, "", "Fastly (SigSci)"},
		{"radware", 200, map[string]string{"x-sl-compstate": "abc"}, "", "Radware AppWall"},
		{"datadome", 403, nil, "datadome security robot", "DataDome"},
		{"kasada", 403, nil, "protected by kasada", "Kasada"},
		{"human", 403, nil, "px-captcha", "HUMAN (PerimeterX)"},
		{"cloudbric", 403, nil, "cloudbric firewall", "Cloudbric"},
		{"barracuda", 403, nil, "barracuda networks", "Barracuda"},
		{"citrix", 403, nil, "netscaler appfw", "Citrix NetScaler"},
		{"fortiweb", 403, nil, "fortiweb blocked", "FortiWeb"},
	}
	for _, tc := range cases {
		got := DetectWAF(tc.status, tc.headers, tc.body)
		if got == nil || got.Name != tc.want {
			t.Fatalf("DetectWAF(%s) = %+v, want %q", tc.name, got, tc.want)
		}
	}
}

func TestEvasionVariants(t *testing.T) {
	variants := EvasionVariants()
	if len(variants) < 8 {
		t.Fatalf("expected >=8 evasion variants, got %d", len(variants))
	}
	unique := map[string]bool{}
	withAlert := 0
	for _, v := range variants {
		if v == "" {
			t.Fatal("empty variant")
		}
		unique[v] = true
		if strings.Contains(strings.ToLower(v), "alert") {
			withAlert++
		}
	}
	if withAlert < len(variants)/2 {
		t.Fatalf("too few alert-bearing variants: %d/%d", withAlert, len(variants))
	}
	if len(unique) != len(variants) {
		t.Fatal("variants are not unique")
	}
}

func TestWAFBypassTechniquesUnknownFallsBackToGeneric(t *testing.T) {
	unknown := WAFBypassTechniques("Some Unknown WAF")
	generic := GenericBypassTechniques()
	if len(unknown) != len(generic) {
		t.Fatalf("unknown WAF should fall back to generic set")
	}
}

func TestDetectedName(t *testing.T) {
	manager := NewWAFManager(nil)
	if manager.DetectedName() != "" {
		t.Fatal("expected empty detected name initially")
	}
}
