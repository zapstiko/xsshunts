package speed

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAdjustDelays(t *testing.T) {
	cases := []struct {
		latency        float64
		curMin, curMax int
		wantMin        int
		wantMax        int
	}{
		{100, 3000, 5000, 750, 1250},   // very fast -> 25%
		{500, 3000, 5000, 1500, 2500},  // fast -> 50%
		{1000, 3000, 5000, 2250, 3750}, // medium -> 75%
		{2000, 3000, 5000, 3000, 5000}, // slow -> unchanged
		{100, 300, 400, 100, 100},      // 100ms floor
		{100, 0, 0, 0, 0},              // invalid current -> unchanged
		{0, 3000, 5000, 3000, 5000},    // invalid latency -> unchanged
		{0.4, 3000, 5000, 750, 1250},   // sub-ms local target -> 25%
	}
	for _, tc := range cases {
		gotMin, gotMax := AdjustDelays(tc.latency, tc.curMin, tc.curMax)
		if gotMin != tc.wantMin || gotMax != tc.wantMax {
			t.Errorf("AdjustDelays(%v, %d, %d) = (%d, %d), want (%d, %d)",
				tc.latency, tc.curMin, tc.curMax, gotMin, gotMax, tc.wantMin, tc.wantMax)
		}
	}
}

func TestProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	result, err := Probe(srv.URL, 2)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if result.Samples != 2 || result.LatencyMS < 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	// Unreachable target must error quickly.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := bad.URL
	bad.Close()
	probeClient.Timeout = 500 * time.Millisecond
	if _, err := Probe(url, 1); err == nil {
		t.Fatal("expected error for unreachable target")
	}
}
