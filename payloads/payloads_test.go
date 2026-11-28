package payloads

import (
	"strings"
	"testing"
)

func TestBypassCategoryPresent(t *testing.T) {
	var bypass []string
	for _, payload := range AllPayloads() {
		if strings.HasPrefix(payload.Key, "bypass_") {
			bypass = append(bypass, payload.Key)
		}
	}
	if len(bypass) < 16 {
		t.Fatalf("expected >=16 bypass payloads, got %d: %v", len(bypass), bypass)
	}
	for _, key := range []string{
		"bypass_svg_animate", "bypass_css_animation", "bypass_iframe_srcdoc",
		"bypass_brutelogic_polyglot", "bypass_sobky_polyglot", "bypass_mxss_noscript",
	} {
		if !contains(bypass, key) {
			t.Fatalf("missing bypass payload %q", key)
		}
	}
}

func TestContextMapIncludesBypassPayloads(t *testing.T) {
	html := ContextMap["html"]
	needed := []string{"bypass_svg_animate", "bypass_css_animation", "bypass_mxss_style"}
	for _, key := range needed {
		found := false
		for _, k := range html {
			if k == key {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("context html missing %q", key)
		}
	}
}

func TestBypassPayloadVerificationFields(t *testing.T) {
	for _, key := range []string{
		"bypass_svg_animate", "bypass_css_animation", "bypass_iframe_srcdoc",
		"bypass_details_ontoggle", "bypass_svg_script_entity",
	} {
		p := GetPayloadData(key)
		if p == nil {
			t.Fatalf("%s missing", key)
		}
		if p.DialogType != "alert" || p.ExpectedValue != 1 || !p.CheckForMatchEnabled() {
			t.Fatalf("%s verification fields wrong: %+v", key, p)
		}
		if p.Regex == nil || p.CheerioRegex == nil {
			t.Fatalf("%s regexes missing", key)
		}
	}
}

func contains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
