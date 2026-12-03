package generator

import (
	"strings"
	"testing"
)

func TestGenerateBasic(t *testing.T) {
	out := Generate(Options{Context: "html", WAF: "generic", Count: 5})
	if len(out) == 0 || len(out) > 5 {
		t.Fatalf("unexpected count: %d", len(out))
	}
	for _, p := range out {
		if !strings.Contains(strings.ToLower(p), "alert") {
			t.Fatalf("payload without alert: %q", p)
		}
	}
}

func TestRestrictions(t *testing.T) {
	out := Generate(Options{Context: "js", WAF: "generic", NoParens: true, Count: 50})
	for _, p := range out {
		if strings.ContainsAny(p, "()") {
			t.Fatalf("no-parens violated: %q", p)
		}
	}

	out = Generate(Options{Context: "attr", WAF: "generic", NoQuotes: true, Count: 50})
	for _, p := range out {
		if strings.ContainsAny(p, "'\"") {
			t.Fatalf("no-quotes violated: %q", p)
		}
	}
}

func TestMaxLength(t *testing.T) {
	out := Generate(Options{Context: "html", WAF: "cloudflare", MaxLength: 40, Count: 50})
	if len(out) == 0 {
		t.Fatal("expected payloads within length limit")
	}
	for _, p := range out {
		if len(p) > 40 {
			t.Fatalf("payload exceeds limit: %q (%d)", p, len(p))
		}
	}
}

func TestUnknownWAFFallsBack(t *testing.T) {
	out := Generate(Options{Context: "html", WAF: "unknown-waf", Count: 5})
	if len(out) == 0 {
		t.Fatal("generic fallback produced no payloads")
	}
}
