package modules

import (
	"fmt"
	"strings"

	"github.com/playwright-community/playwright-go"

	"github.com/zapstiko/xsshunts/browser"
	"github.com/zapstiko/xsshunts/detection"
	"github.com/zapstiko/xsshunts/logger"
	"github.com/zapstiko/xsshunts/models"
	"github.com/zapstiko/xsshunts/payloads"
	"github.com/zapstiko/xsshunts/utils"
)

// runDialogGETPayloadTests tests a list of payloads against one GET/DOM
// parameter using any-dialog verification plus reflection matching.
func runDialogGETPayloadTests(sess *browser.Session, param *models.Parameter, payloadsList []string,
	cfg *models.ScanConfig, log *logger.Logger, waf *detection.WAFManager,
	contextLabel, payloadKey string) []*models.XSSFinding {

	var findings []*models.XSSFinding
	for i, payloadValue := range payloadListUnique(payloadsList) {
		if log != nil {
			log.Trying(fmt.Sprintf("[%s] payload #%d", contextLabel, i+1), payloadValue)
		}
		delayMin, delayMax := cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)

		pocURL := utils.BuildPayloadedURL(param.ActionURL, param.ParamName, payloadValue)
		payloadData := &payloads.PayloadData{
			Name:          fmt.Sprintf("[%s] payload #%d", contextLabel, i+1),
			Payload:       payloadValue,
			DialogType:    "*any",
			ExpectedValue: 0,
			CheckForMatch: 0,
		}

		out := runNavProbe(sess, pocURL, payloadData, cfg, waf, log)
		confirmed := out.XSScan == 1
		reflected := !confirmed && strings.Contains(out.HTML, payloadValue)
		confidence := detection.CalculateConfidence(out.XSScan, boolToInt(reflected))

		if log != nil {
			log.TestBlock(logger.TestBlockOpts{
				Method:      param.Location,
				ParamName:   param.ParamName,
				Context:     contextLabel,
				PayloadName: payloadData.Name,
				PayloadStr:  payloadValue,
				RequestDesc: "GET " + pocURL,
				Confidence:  confidence,
				IsXSS:       confirmed,
				IsMatch:     reflected,
			})
		}

		if confirmed {
			cfg.MarkVerifiedFound()
		}
		if confirmed || reflected {
			finding := models.NewXSSFinding()
			finding.Endpoint = param.ActionURL
			finding.ParamName = param.ParamName
			finding.Context = contextLabel
			finding.PayloadName = payloadData.Name
			finding.PayloadKey = payloadKey
			finding.PayloadValue = payloadValue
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
					log.Debug(fmt.Sprintf("payload confirmed for '%s' (%s); halting further tests", param.ParamName, contextLabel))
				}
				break
			}
		}

		delayMin, delayMax = cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)
	}
	return findings
}

// runDialogPOSTPayloadTests tests a list of payloads against one POST
// parameter by re-submitting the discovered form with the payload embedded.
func runDialogPOSTPayloadTests(sess *browser.Session, endpoint string, params []*models.Parameter,
	param *models.Parameter, payloadsList []string, cfg *models.ScanConfig,
	log *logger.Logger, waf *detection.WAFManager,
	contextLabel, payloadKey string) []*models.XSSFinding {

	var findings []*models.XSSFinding
	for ci, payloadValue := range payloadListUnique(payloadsList) {
		if log != nil {
			log.Trying(fmt.Sprintf("[%s] POST payload #%d", contextLabel, ci+1), payloadValue)
		}
		delayMin, delayMax := cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)

		requestBody := utils.BuildPayloadedBody(params, param.ParamName, payloadValue)
		xsScan, xsMatch := 0, 0
		text, responseURL := "", ""
		var responseHeaders map[string]string

		sess.ExpectDialogAny()
		func() {
			defer sess.ClearDialog()

			if _, err := sess.Goto(endpoint); err != nil {
				_, _ = sess.Page.Goto("about:blank", playwright.PageGotoOptions{Timeout: playwright.Float(5000)})
			}

			formIndex := -1
			if v, err := sess.Eval(`(targetName) => {
				const forms = [...document.querySelectorAll('form')];
				for (let i = 0; i < forms.length; i++) {
					if (forms[i].querySelector(`+"`[name=\"${targetName}\"]`"+`)) return i;
				}
				return -1;
			}`, param.ParamName); err == nil {
				formIndex = toInt(v)
			}

			paramsArg := make([]map[string]string, 0, len(params))
			for _, p := range params {
				paramsArg = append(paramsArg, map[string]string{"param_name": p.ParamName, "param_value": p.ParamValue})
			}

			var navResp playwright.Response
			if formIndex != -1 {
				_, _ = sess.Eval(`({ formIndex, params, targetName, payload }) => {
					const form = document.querySelectorAll('form')[formIndex];
					for (const p of params) {
						let input = form.querySelector(`+"`[name=\"${p.param_name}\"]`"+`);
						if (!input) {
							input = document.createElement('input');
							input.name = p.param_name;
							form.appendChild(input);
						}
						if (p.param_name === targetName) {
							input.value = payload;
						} else {
							input.value = p.param_value || '';
						}
					}
				}`, map[string]interface{}{"formIndex": formIndex, "params": paramsArg, "targetName": param.ParamName, "payload": payloadValue})

				navResp, _ = sess.SubmitAndWait(`(formIndex) => {
					document.querySelectorAll('form')[formIndex].requestSubmit();
				}`, formIndex)
				if navResp != nil {
					responseHeaders, _ = navResp.AllHeaders()
					text = fmt.Sprintf("HTTP %d %s", navResp.Status(), navResp.StatusText())
				}
			} else {
				navResp, _ = sess.SubmitAndWait(`({ action, params, targetName, payload }) => {
					const form = document.createElement('form');
					form.method = 'POST';
					form.action = action;
					for (const p of params) {
						const input = document.createElement('input');
						input.type = 'hidden';
						input.name = p.param_name;
						input.value = (p.param_name === targetName) ? payload : (p.param_value || '');
						form.appendChild(input);
					}
					document.body.appendChild(form);
					form.submit();
				}`, map[string]interface{}{"action": endpoint, "params": paramsArg, "targetName": param.ParamName, "payload": payloadValue})
				if navResp != nil {
					responseHeaders, _ = navResp.AllHeaders()
					text = fmt.Sprintf("HTTP %d %s", navResp.Status(), navResp.StatusText())
				}
			}

			sess.WaitNetworkIdle(3000)
			responseURL = sess.PageURL()
			renderedHTML, _ := sess.Content()

			if waf != nil {
				statusCode := 200
				if navResp != nil {
					statusCode = navResp.Status()
				}
				waf.HandleResponse(statusCode, responseHeaders, renderedHTML, cfg)
			}

			// Park the page: kills timers/workers left by the payload.
			sess.Park()

			if sess.DialogMatched() {
				xsScan = 1
			}
			if xsScan == 0 && strings.Contains(renderedHTML, payloadValue) {
				xsMatch = 1
			}
		}()

		finalXSS := 0
		if xsScan == 1 {
			finalXSS = 1
		}
		confidence := detection.CalculateConfidence(xsScan, xsMatch)

		finding := models.NewXSSFinding()
		finding.Endpoint = endpoint
		finding.ParamName = param.ParamName
		finding.Context = contextLabel
		finding.PayloadName = fmt.Sprintf("[%s] POST payload #%d", contextLabel, ci+1)
		finding.PayloadKey = payloadKey
		finding.PayloadValue = payloadValue
		finding.RequestMethod = "POST"
		finding.RequestURL = endpoint
		finding.RequestBody = requestBody
		finding.XSS = finalXSS
		finding.Confidence = confidence
		finding.XSScan = xsScan
		finding.XSMatch = xsMatch
		finding.ResponseURL = responseURL
		finding.ResponseHeaders = responseHeaders
		finding.Text = text
		finding.CreatedAt = utils.CurrentTime()
		findings = append(findings, finding)

		if log != nil {
			log.TestBlock(logger.TestBlockOpts{
				Method:      "POST",
				ParamName:   param.ParamName,
				Context:     contextLabel,
				PayloadName: finding.PayloadName,
				PayloadStr:  payloadValue,
				RequestDesc: "POST " + endpoint,
				Postfields:  requestBody,
				Confidence:  confidence,
				IsXSS:       finalXSS == 1,
				IsMatch:     xsMatch == 1 && finalXSS == 0,
			})
		}

		if finalXSS == 1 {
			cfg.MarkVerifiedFound()
			if log != nil {
				log.Debug(fmt.Sprintf("payload confirmed for POST '%s' (%s); halting further tests", param.ParamName, contextLabel))
			}
			break
		}

		delayMin, delayMax = cfg.GetDelays()
		utils.DelayMs(delayMin, delayMax)
	}
	return findings
}
