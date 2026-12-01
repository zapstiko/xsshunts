// Package speed implements the auto-speed feature: an initial latency probe
// of the target that lets the scanner safely raise its request rate.
package speed

import (
	"fmt"
	"io"
	"net/http"
	"time"
)

// Result holds the outcome of the latency probe.
type Result struct {
	LatencyMS float64
	Samples   int
}

var probeClient = &http.Client{Timeout: 5 * time.Second}

// Probe measures the average response latency of the target with a small
// number of lightweight GET requests (headers only, body discarded).
func Probe(targetURL string, samples int) (*Result, error) {
	if samples <= 0 {
		samples = 2
	}
	var total time.Duration
	var ok int
	client := probeClient

	for i := 0; i < samples; i++ {
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "xsshunts-autospeed")

		start := time.Now()
		resp, err := client.Do(req)
		latency := time.Since(start)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if resp.StatusCode > 0 {
			total += latency
			ok++
		}
	}
	if ok == 0 {
		return nil, fmt.Errorf("target did not respond to %d probe request(s)", samples)
	}
	avg := total / time.Duration(ok)
	return &Result{LatencyMS: float64(avg) / float64(time.Millisecond), Samples: ok}, nil
}

// AdjustDelays computes a faster delay window for a measured target latency.
// Speed is only ever increased (delays only shrink), with a 100ms floor.
func AdjustDelays(latencyMS float64, curMin, curMax int) (int, int) {
	if latencyMS <= 0 || curMin <= 0 {
		return curMin, curMax
	}

	var factor float64
	switch {
	case latencyMS <= 250:
		factor = 0.25
	case latencyMS <= 750:
		factor = 0.5
	case latencyMS <= 1500:
		factor = 0.75
	default:
		return curMin, curMax
	}

	newMin := int(float64(curMin) * factor)
	newMax := int(float64(curMax) * factor)
	if newMin < 100 {
		newMin = 100
	}
	if newMax < newMin {
		newMax = newMin
	}
	if newMax < 100 {
		newMax = 100
	}

	// Only apply when it is actually an increase in speed.
	if newMin >= curMin && newMax >= curMax {
		return curMin, curMax
	}
	return newMin, newMax
}
