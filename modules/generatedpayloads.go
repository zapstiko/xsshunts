package modules

import (
	"fmt"
	"strings"

	"github.com/zapstiko/xsshunts/browser"
	"github.com/zapstiko/xsshunts/detection"
	"github.com/zapstiko/xsshunts/generator"
	"github.com/zapstiko/xsshunts/logger"
	"github.com/zapstiko/xsshunts/models"
)

// generatorContextOrder is the priority order of generator contexts.
var generatorContextOrder = []string{"html", "attr", "js", "url"}

// paramGeneratorContext maps a parameter to a generator context based on its
// reflection analysis (attribute/javascript/url/html), defaulting to html.
func paramGeneratorContext(param *models.Parameter) string {
	for _, ref := range param.Reflections {
		if !ref.Reflected || ref.Context == "" {
			continue
		}
		switch strings.ToLower(ref.Context) {
		case "attribute":
			return "attr"
		case "javascript":
			return "js"
		case "url":
			return "url"
		case "html":
			return "html"
		}
	}
	if param.CustomContext != "" {
		switch strings.ToLower(param.CustomContext) {
		case "attr", "attribute":
			return "attr"
		case "js", "javascript":
			return "js"
		case "url":
			return "url"
		}
	}
	return "html"
}

// RunGeneratedPayloads automatically generates evasion payloads based on
// target analysis (detected WAF + discovered injection contexts) and tests
// them against GET/DOM/POST parameters. Findings are recorded only when a
// dialog confirms execution.
func RunGeneratedPayloads(sess *browser.Session, parameters []*models.Parameter, cfg *models.ScanConfig,
	log *logger.Logger, waf *detection.WAFManager, wafName string) []*models.XSSFinding {

	if wafName == "" {
		wafName = "generic"
	}
	if cfg.IsVerifiedFound() {
		// A verified XSS was already confirmed; skip the generated sweep.
		return nil
	}

	if log != nil {
		log.Action(fmt.Sprintf("auto-generating payloads based on target analysis (WAF: %s)...", wafName))
	}

	// Group GET/DOM and POST parameters by generator context.
	type group struct {
		getParams  []*models.Parameter
		postParams []*models.Parameter
	}
	groups := map[string]*group{}
	var ctxOrder []string

	for _, param := range parameters {
		context := paramGeneratorContext(param)
		actionURL := param.ActionURL
		if actionURL == "" {
			actionURL = cfg.TargetURL
		}
		param.ActionURL = actionURL

		g, ok := groups[context]
		if !ok {
			g = &group{}
			groups[context] = g
			ctxOrder = append(ctxOrder, context)
		}
		if param.Location == "POST" {
			g.postParams = append(g.postParams, param)
		} else {
			g.getParams = append(g.getParams, param)
		}
	}

	findings := []*models.XSSFinding{}
	for _, context := range generatorContextOrder {
		g, ok := groups[context]
		if !ok {
			continue
		}
		generated := generator.Generate(generator.Options{
			Context: context,
			WAF:     wafName,
			Count:   12,
		})
		if log != nil {
			log.Info(fmt.Sprintf("  %s context: %d generated evasion payload(s) (%s set)", context, len(generated), wafName))
		}
		if len(generated) == 0 {
			continue
		}

		for _, param := range g.getParams {
			if log != nil {
				log.StartParamTest(param.ParamName, param.Location, context+" (generated)")
			}
			findings = append(findings, runDialogGETPayloadTests(sess, param, generated,
				cfg, log, waf, "generated_"+context, "generated_"+context+"_payload")...)
		}
		for _, param := range g.postParams {
			if log != nil {
				log.StartParamTest(param.ParamName, "POST", context+" (generated)")
			}
			findings = append(findings, runDialogPOSTPayloadTests(sess, param.ActionURL, paramsOf(g.getParams, g.postParams), param,
				generated, cfg, log, waf, "generated_"+context, "generated_"+context+"_post_payload")...)
		}
	}
	return findings
}

// paramsOf returns all parameters of a group (GET + POST) for body building.
func paramsOf(getParams, postParams []*models.Parameter) []*models.Parameter {
	out := append([]*models.Parameter(nil), getParams...)
	out = append(out, postParams...)
	return out
}
