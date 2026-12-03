package recipe

import "strings"

const dryRunFindingMsg = "apply cell must read PARAMETER_DRY_RUN, or the recipe needs a check cell: a dry run without check cells runs the apply cells"

func dryRunFindings(r *Recipe) []Finding {
	if r == nil {
		return nil
	}

	if r.Spec.Risk == "read" {
		return nil
	}

	for _, c := range r.Spec.Cells {
		if c.Type == "code" && c.Phase == "check" {
			return nil
		}
	}

	var findings []Finding
	for _, c := range r.Spec.Cells {
		if c.Type == "code" && c.Phase == "apply" && !strings.Contains(c.Source, "DRY_RUN") {
			findings = append(findings, Finding{
				Cell: c.ID,
				Msg:  dryRunFindingMsg,
			})
		}
	}

	return findings
}
