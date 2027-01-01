package engine

import (
	"fmt"
	"strings"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

// GeneratePostmortem builds a structured Markdown incident report after resolution or revert.
func GeneratePostmortem(inc api.IncidentReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Incident Postmortem: %s\n\n", inc.ID)
	fmt.Fprintf(&b, "- **Workload:** `%s/%s` (%s)\n", inc.Namespace, inc.Workload, inc.Kind)
	fmt.Fprintf(&b, "- **Severity:** `%s`\n", inc.Severity)
	fmt.Fprintf(&b, "- **Outcome:** `%s`\n", inc.Phase)
	fmt.Fprintf(&b, "- **Detected At:** `%s`\n", inc.DetectedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	if inc.ResolvedAt != nil {
		fmt.Fprintf(&b, "- **Closed At:** `%s`\n", inc.ResolvedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
		fmt.Fprintf(&b, "- **MTTR:** `%.1fs`\n", inc.MTTRSeconds)
	}

	b.WriteString("\n## Root Cause Summary\n\n")
	fmt.Fprintf(&b, "**%s** (category: `%s`, confidence: `%.0f%%`)\n\n",
		inc.RootCause.Summary, inc.RootCause.Category, inc.RootCause.Confidence*100)

	b.WriteString("### Correlated Evidence\n\n")
	for _, ev := range inc.RootCause.Evidence {
		fmt.Fprintf(&b, "- `[%s]` %s (weight: `%.2f`)", ev.Source, ev.Summary, ev.Weight)
		if ev.Detail != "" {
			fmt.Fprintf(&b, " — `%s`", ev.Detail)
		}
		b.WriteByte('\n')
	}

	b.WriteString("\n## Telemetry Impact\n\n")
	b.WriteString("| Metric | During Incident | Post-Remediation |\n")
	b.WriteString("| :--- | :---: | :---: |\n")
	fmt.Fprintf(&b, "| Error Rate | %.2f%% | %.2f%% |\n", inc.PreMetrics.ErrorRatePct, inc.PostMetrics.ErrorRatePct)
	fmt.Fprintf(&b, "| P99 Latency | %.0f ms | %.0f ms |\n", inc.PreMetrics.P99LatencyMs, inc.PostMetrics.P99LatencyMs)
	fmt.Fprintf(&b, "| CPU Utilization | %.1f%% | %.1f%% |\n", inc.PreMetrics.CPUUtilPct, inc.PostMetrics.CPUUtilPct)
	fmt.Fprintf(&b, "| Memory Utilization | %.1f%% | %.1f%% |\n", inc.PreMetrics.MemoryUtilPct, inc.PostMetrics.MemoryUtilPct)
	fmt.Fprintf(&b, "| Ready Replicas | %d/%d | %d/%d |\n",
		inc.PreMetrics.ReadyReplicas, inc.PreMetrics.DesiredReplicas,
		inc.PostMetrics.ReadyReplicas, inc.PostMetrics.DesiredReplicas)

	if inc.Remediation != nil {
		b.WriteString("\n## Autonomous Remediation\n\n")
		fmt.Fprintf(&b, "- **Action:** `%s` on `%s`\n", inc.Remediation.Action, inc.Remediation.Target)
		fmt.Fprintf(&b, "- **Dry Run:** `%v`\n", inc.Remediation.DryRun)
		fmt.Fprintf(&b, "- **Verification Probes:** `%d` (healthy: `%v`)\n", inc.Remediation.VerificationRuns, inc.Remediation.VerifiedHealthy)
		if inc.Remediation.Reverted {
			fmt.Fprintf(&b, "- **Reverted:** `true` — %s\n", inc.Remediation.RevertReason)
		}
		for _, note := range inc.Remediation.GuardrailNotes {
			fmt.Fprintf(&b, "- **Guardrail:** %s\n", note)
		}
	}

	b.WriteString("\n## Timeline\n\n")
	for _, entry := range inc.Timeline {
		fmt.Fprintf(&b, "- `%s` **%s** — %s\n",
			entry.Timestamp.UTC().Format("15:04:05"), entry.Stage, entry.Message)
	}

	b.WriteString("\n## Suggested Follow-Ups\n\n")
	switch inc.RootCause.Category {
	case api.CauseBadRollout:
		b.WriteString("- Add automated canary analysis and synthetic error-rate gating before promoting to 100%.\n")
		b.WriteString("- Diff the rolled-back revision manifest and application commit before re-deploying.\n")
	case api.CauseOOMKill:
		b.WriteString("- Capture heap profiles under staging load and verify bounded cache eviction.\n")
		b.WriteString("- Review memory requests/limits with VPA recommendations.\n")
	case api.CauseImagePullError:
		b.WriteString("- Enforce immutable image digests and registry pull verification in CI prior to merge.\n")
	case api.CauseTrafficSpike:
		b.WriteString("- Tune HPA target CPU/RPS thresholds and verify upstream rate-limiting/caching.\n")
	case api.CauseNodeDegradation:
		b.WriteString("- Inspect kubelet logs, disk I/O pressure, and PodDisruptionBudgets on the cordoned node.\n")
	default:
		b.WriteString("- Review workload logs and add targeted alert rules/runbooks for this failure mode.\n")
	}

	return b.String()
}
