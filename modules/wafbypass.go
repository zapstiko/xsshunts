package modules

import (
	"fmt"
	"strings"

	"github.com/zapstiko/xsshunts/browser"
	"github.com/zapstiko/xsshunts/detection"
	"github.com/zapstiko/xsshunts/logger"
	"github.com/zapstiko/xsshunts/models"
	"github.com/zapstiko/xsshunts/payloads"
	"github.com/zapstiko/xsshunts/utils"
)

// RunWAFBypass uses the WAF detected during the scan and tests documented
// evasion techniques plus dynamically generated evasion variants against
// GET/DOM parameters. Findings are recorded only when a dialog confirms
// execution behind the detected WAF.
func RunWAFBypass(sess *browser.Session, parameters []*models.Parameter, cfg *models.ScanConfig,
	log *logger.Logger, waf *detection.WAFManager) []*models.XSSFinding {

	wafName := waf.DetectedName()
	if wafName == "" {
		if log != nil {
			log.Info("WAF bypass: no WAF detected during this scan; module skipped")
		}
		return nil
	}

	techniques := detection.WAFBypassTechniques(wafName)
	reportWAFBypass(log, wafName, techniques)

	// Build the payload list: documented technique payloads + evasion variants.
	type wafPayload struct {
		name    string
		payload string
	}
	var payloadList []wafPayload
	seen := map[string]bool{}
	add := func(name, payload string) {
		if payload == "" || seen[payload] {
			return
		}
		seen[payload] = true
		payloadList = append(payloadList, wafPayload{name: name, payload: payload})
	}

	for _, technique := range techniques {
		for _, payload := range technique.Payloads {
			// Skip payloads that reference attacker infrastructure or placeholders.
			lower := strings.ToLower(payload)
			if strings.Contains(lower, "attacker") || strings.Contains(lower, "takeover") ||
				strings.Contains(lower, "nonce") || strings.Contains(lower, "allowed.example") ||
				strings.Contains(lower, "pad") {
				continue
			}
			add(technique.Name, payload)
		}
	}
	for _, variant := range detection.EvasionVariants() {
		add("Evasion variant", variant)
	}
	if len(payloadList) > 12 {
		payloadList = payloadList[:12]
	}

	var targetParams []*models.Parameter
	paramSeen := map[string]bool{}
	for _, param := range parameters {
		if param.Location != "GET" && param.Location != "DOM" {
			continue
		}
		actionURL := param.ActionURL
		if actionURL == "" {
			actionURL = cfg.TargetURL
		}
		key := strings.ToLower(actionURL) + "|" + strings.ToLower(param.ParamName)
		if paramSeen[key] {
			continue
		}
		paramSeen[key] = true
		param.ActionURL = actionURL
		targetParams = append(targetParams, param)
	}
	if len(targetParams) == 0 {
		if log != nil {
			log.Warning("WAF bypass: payloads require a GET/DOM parameter, but none were discovered")
		}
		return nil
	}

	findings := []*models.XSSFinding{}
	for _, param := range targetParams {
		if log != nil {
			log.StartParamTest(param.ParamName, "WAF", "waf_bypass")
		}
		for _, item := range payloadList {
			if log != nil {
				log.Trying("[WAF] "+item.name, item.payload)
			}
			delayMin, delayMax := cfg.GetDelays()
			utils.DelayMs(delayMin, delayMax)

			pocURL := utils.BuildPayloadedURL(param.ActionURL, param.ParamName, item.payload)
			payloadData := &payloads.PayloadData{
				Key:           "waf_bypass",
				Name:          "[WAF] " + item.name,
				Payload:       item.payload,
				DialogType:    "alert",
				ExpectedValue: 1,
				CheckForMatch: 0,
			}

			outcome := runNavProbe(sess, pocURL, payloadData, cfg, waf, log)
			confirmed := outcome.XSScan == 1
			confidence := detection.CalculateConfidence(outcome.XSScan, 0)

			if log != nil {
				log.TestBlock(logger.TestBlockOpts{
					Method:      "WAF",
					ParamName:   param.ParamName,
					Context:     "waf_bypass",
					PayloadName: "[WAF] " + item.name,
					PayloadStr:  item.payload,
					RequestDesc: "GET " + pocURL,
					Confidence:  confidence,
					IsXSS:       confirmed,
				})
			}

			if confirmed {
				cfg.MarkVerifiedFound()
				finding := models.NewXSSFinding()
				finding.Endpoint = param.ActionURL
				finding.ParamName = param.ParamName
				finding.Context = "waf_bypass"
				finding.PayloadName = "[WAF] " + item.name
				finding.PayloadKey = "waf_" + item.name
				finding.PayloadValue = item.payload
				finding.RequestMethod = param.Location
				finding.RequestURL = pocURL
				finding.XSS = 1
				finding.Confidence = confidence
				finding.XSScan = 1
				finding.ResponseURL = outcome.ResponseURL
				finding.ResponseHeaders = outcome.ResponseHeaders
				finding.Text = outcome.Text
				finding.CreatedAt = utils.CurrentTime()
				finding.ProofOfConcept = pocURL
				findings = append(findings, finding)
				if log != nil {
					log.Success(fmt.Sprintf("[WAF] payload executed behind %s: %s", wafName, item.name))
				}
				break
			}

			delayMin, delayMax = cfg.GetDelays()
			utils.DelayMs(delayMin, delayMax)
		}
	}
	return findings
}

func reportWAFBypass(log *logger.Logger, wafName string, techniques []detection.BypassTechnique) {
	if log == nil || log.Silent {
		return
	}
	log.Info(fmt.Sprintf("WAF bypass analysis: %s detected", wafName))
	if len(techniques) == 0 {
		log.Info("  no documented bypass techniques for this WAF")
		return
	}
	log.Info(fmt.Sprintf("  documented evasion technique(s): %d", len(techniques)))
	for _, technique := range techniques {
		log.Success("    - " + technique.Name)
		log.Debug("      " + technique.Description)
		if len(technique.Payloads) > 0 {
			log.Debug("      example: " + technique.Payloads[0])
		}
	}
	log.Info("  dynamically generated evasion variants will be tested against GET/DOM parameters")
}
