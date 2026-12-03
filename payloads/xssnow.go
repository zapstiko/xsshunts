package payloads

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed xssnow_payloads.json
var rawXSSNow []byte

type xssnowEntry struct {
	Code string `json:"code"`
}

// PayloadsXSSNow returns the community payload database imported from the
// XSSNow project (dr34mhacks/XSSNow, MIT license; 1000+ payloads collected
// from public disclosures on X/Twitter and GitHub).
func PayloadsXSSNow() []string {
	var entries []xssnowEntry
	if err := json.Unmarshal(rawXSSNow, &entries); err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		code := strings.TrimSpace(entry.Code)
		if code != "" {
			out = append(out, code)
		}
	}
	return out
}
