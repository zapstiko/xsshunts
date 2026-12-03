package csp

import (
	_ "embed"
	"encoding/json"
)

//go:embed jsonp_gadgets.json
var rawJSONPGadgets []byte

// JSONPGadget is one known JSONP endpoint usable for CSP allowlist bypasses.
type JSONPGadget struct {
	Domain string `json:"domain"`
	Code   string `json:"code"`
}

var (
	jsonpGadgetsCache []JSONPGadget
	jsonpLoaded       bool
)

// AllJSONPGadgets returns the full JSONP gadget database (imported from the
// XSSNow project and JSONBee public collections).
func AllJSONPGadgets() []JSONPGadget {
	if jsonpLoaded {
		return jsonpGadgetsCache
	}
	var gadgets []JSONPGadget
	_ = json.Unmarshal(rawJSONPGadgets, &gadgets)
	jsonpGadgetsCache = gadgets
	jsonpLoaded = true
	return jsonpGadgetsCache
}

// JSONPGadgetsForHosts returns gadgets whose domain is allowed by any of the
// given CSP script sources (wildcards and broad schemes supported).
func JSONPGadgetsForHosts(sources []string) []JSONPGadget {
	var out []JSONPGadget
	seen := map[string]bool{}
	for _, gadget := range AllJSONPGadgets() {
		for _, src := range sources {
			if sourceAllowsHost(src, gadget.Domain) {
				key := gadget.Domain + "|" + gadget.Code
				if !seen[key] {
					seen[key] = true
					out = append(out, gadget)
				}
				break
			}
		}
	}
	return out
}
