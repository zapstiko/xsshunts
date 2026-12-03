package payloads

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed community_payloads.json
var rawCommunity []byte

type communityEntry struct {
	Code string `json:"code"`
}

// CommunityPayloads returns the built-in community payload database
// (1000+ payloads collected from public security research disclosures).
func CommunityPayloads() []string {
	var entries []communityEntry
	if err := json.Unmarshal(rawCommunity, &entries); err != nil {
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
