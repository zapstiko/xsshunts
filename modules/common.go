package modules

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/zapstiko/xsshunts/browser"
	"github.com/zapstiko/xsshunts/detection"
	"github.com/zapstiko/xsshunts/logger"
	"github.com/zapstiko/xsshunts/models"
	"github.com/zapstiko/xsshunts/payloads"
	"github.com/zapstiko/xsshunts/utils"
)

// urlParse is a tiny wrapper used across modules.
func urlParse(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// toInt converts a JavaScript number result to int.
func toInt(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return int(n)
	case int64:
		return int(n)
	default:
		return -1
	}
}

// navOutcome is the result of one page-load XSS probe.
type navOutcome struct {
	XSScan          int
	XSMatch         int
	Text            string
	ResponseURL     string
	ResponseHeaders map[string]string
	HTML            string
}

// runCustomPayloadTests tests user-supplied payloads against one parameter
// using any-script-dialog verification plus reflection-based matching.
func runCustomPayloadTests(sess *browser.Session, param *models.Parameter, cfg *models.ScanConfig,
	log *logger.Logger, waf *detection.WAFManager) []*models.XSSFinding {

	var findings []*models.XSSFinding
	for i, customPayload := range payloadListUnique(cfg.CustomPayloads) {
		if log != nil {
			log.Trying(fmt.Sprintf("[custom] payload #%d", i+1), customPayload)
		}
		delayMin, delayMax := cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)

		pocURL := utils.BuildPayloadedURL(param.ActionURL, param.ParamName, customPayload)
		payloadData := &payloads.PayloadData{
			Name:          fmt.Sprintf("[custom] payload #%d", i+1),
			Payload:       customPayload,
			DialogType:    "*any",
			ExpectedValue: 0,
			CheckForMatch: 0,
		}

		out := runNavProbe(sess, pocURL, payloadData, cfg, waf, log)
		confirmed := out.XSScan == 1
		reflected := !confirmed && strings.Contains(out.HTML, customPayload)
		confidence := detection.CalculateConfidence(out.XSScan, boolToInt(reflected))

		if log != nil {
			log.TestBlock(logger.TestBlockOpts{
				Method:      param.Location,
				ParamName:   param.ParamName,
				Context:     "custom",
				PayloadName: payloadData.Name,
				PayloadStr:  customPayload,
				RequestDesc: "GET " + pocURL,
				Confidence:  confidence,
				IsXSS:       confirmed,
				IsMatch:     reflected,
			})
		}

		if confirmed || reflected {
			finding := models.NewXSSFinding()
			finding.Endpoint = param.ActionURL
			finding.ParamName = param.ParamName
			finding.Context = "custom"
			finding.PayloadName = payloadData.Name
			finding.PayloadKey = "custom_payload"
			finding.PayloadValue = customPayload
			finding.RequestMethod = param.Location
			finding.RequestURL = pocURL
			finding.XSS = boolToInt(confirmed)
			finding.Confidence = confidence
			finding.XSScan = out.XSScan
			finding.XSMatch = boolToInt(reflected)
			finding.ResponseURL = out.ResponseURL
			finding.ResponseHeaders = out.ResponseHeaders
			finding.Text = out.Text
			finding.CreatedAt = utils.CurrentTime()
			finding.ProofOfConcept = pocURL
			findings = append(findings, finding)
			if confirmed {
				if log != nil {
					log.Debug(fmt.Sprintf("custom payload confirmed for '%s'; halting further tests", param.ParamName))
				}
				break
			}
		}

		delayMin, delayMax = cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)
	}
	return findings
}

// payloadListUnique trims and dedupes a payload list, preserving order.
func payloadListUnique(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// runNavProbe loads a payloaded URL, waits for a possible dialog, and checks DOM matches.
func runNavProbe(sess *browser.Session, targetURL string, payloadData *payloads.PayloadData,
	cfg *models.ScanConfig, waf *detection.WAFManager, log *logger.Logger) navOutcome {

	out := navOutcome{}
	if payloadData.DialogType == "*any" {
		sess.ExpectDialogAny()
	} else {
		sess.ExpectDialog(payloadData.DialogType, payloadData.ExpectedValue)
	}
	defer sess.ClearDialog()

	resp, err := sess.Goto(targetURL)
	if err != nil {
		out.Text = utils.CleanErrorText(err.Error())
		return out
	}

	sess.WaitNetworkIdle(3000)
	out.ResponseURL = sess.PageURL()

	var headers map[string]string
	if resp != nil {
		headers, _ = resp.AllHeaders()
		out.ResponseHeaders = headers
		out.Text = fmt.Sprintf("HTTP %d %s", resp.Status(), resp.StatusText())
	}

	html, _ := sess.Content()
	out.HTML = html
	if log != nil {
		log.Debug(fmt.Sprintf("probe returned %s (%d chars)", out.Text, len(html)))
	}

	// Park the page: kills timers/workers/observers left by the payload.
	sess.Park()

	if waf != nil && resp != nil && cfg != nil {
		waf.HandleResponse(resp.Status(), headers, html, cfg)
	}

	if sess.DialogMatched() {
		out.XSScan = 1
	}
	if out.XSScan == 0 && payloadData.CheckForMatchEnabled() && utils.DetectMatch(html, payloadData) {
		out.XSMatch = 1
		if log != nil {
			log.Debug(fmt.Sprintf("DOM match confirmed for payload '%s'", payloadData.Name))
		}
	}
	return out
}
