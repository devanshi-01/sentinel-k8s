package engine

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
)

// AnalysisResult contains anomaly detection status, severity, and ranked causal hypotheses.
type AnalysisResult struct {
	Anomalous  bool
	Severity   api.Severity
	Title      string
	Primary    api.Hypothesis
	Candidates []api.Hypothesis
}

// Analyzer performs multi-signal weighted Root-Cause Analysis on a workload snapshot.
type Analyzer struct {
	RolloutWindow time.Duration
}

// NewAnalyzer returns an RCA Analyzer with sensible defaults.
func NewAnalyzer() *Analyzer {
	return &Analyzer{
		RolloutWindow: 15 * time.Minute,
	}
}

// Analyze correlates metrics, pod states, logs, K8s events, rollout recency, and node conditions.
func (a *Analyzer) Analyze(w k8s.WorkloadState, nodes []k8s.NodeState, slo api.SLOSpec, now time.Time) AnalysisResult {
	m := w.Metrics
	readyRatio := 1.0
	if w.DesiredReplicas > 0 {
		readyRatio = float64(w.ReadyReplicas) / float64(w.DesiredReplicas)
	}

	var oomCount, crashCount, imagePullCount, totalRestarts int
	var hasBadNode bool
	var badNodeName string

	nodeByName := make(map[string]k8s.NodeState, len(nodes))
	for _, n := range nodes {
		nodeByName[n.Name] = n
	}

	for _, p := range w.Pods {
		totalRestarts += int(p.Restarts)
		if p.TerminationReason == "OOMKilled" || p.ExitCode == 137 {
			oomCount++
		}
		if p.WaitingReason == "CrashLoopBackOff" {
			crashCount++
		}
		if p.WaitingReason == "ImagePullBackOff" || p.WaitingReason == "ErrImagePull" {
			imagePullCount++
		}
		if node, ok := nodeByName[p.NodeName]; ok && (!node.Ready || node.DiskPressure || node.MemoryPressure) && !node.Unschedulable {
			hasBadNode = true
			badNodeName = node.Name
		}
	}

	// Determine whether SLO or pod health is breached.
	sloBreached := m.ErrorRatePct > slo.MaxErrorRatePct ||
		m.P99LatencyMs > slo.MaxP99LatencyMs ||
		readyRatio < slo.MinReadyRatio ||
		oomCount > 0 || crashCount > 0 || imagePullCount > 0 || hasBadNode

	if !sloBreached {
		return AnalysisResult{Anomalous: false}
	}

	candidates := []api.Hypothesis{}
	add := func(cat api.RootCauseCategory, summary string, action api.ActionType, reason string, ev []api.EvidenceItem) {
		var raw float64
		for _, e := range ev {
			raw += e.Weight
		}
		if raw <= 0 {
			return
		}
		candidates = append(candidates, api.Hypothesis{
			Category:          cat,
			Summary:           summary,
			Confidence:        raw, // normalized below
			RecommendedAction: action,
			ActionReason:      reason,
			Evidence:          ev,
		})
	}

	rolloutAge := now.Sub(w.LastRolloutAt)
	recentRollout := !w.LastRolloutAt.IsZero() && rolloutAge >= 0 && rolloutAge <= a.RolloutWindow && w.PreviousImage != ""

	// 1. Image Pull Failure
	if imagePullCount > 0 {
		ev := []api.EvidenceItem{
			{
				Source:    "event",
				Summary:   fmt.Sprintf("%d pod(s) stuck in ImagePullBackOff / ErrImagePull", imagePullCount),
				Detail:    fmt.Sprintf("Current image %q failed to pull", w.Image),
				Weight:    0.58,
				Timestamp: now,
			},
		}
		if recentRollout {
			ev = append(ev, api.EvidenceItem{
				Source:    "rollout",
				Summary:   fmt.Sprintf("Deployment revision %d rolled out %s ago", w.Revision, rolloutAge.Round(time.Second)),
				Detail:    fmt.Sprintf("Image changed from %s -> %s", w.PreviousImage, w.Image),
				Weight:    0.34,
				Timestamp: w.LastRolloutAt,
			})
		}
		if hasEvent(w.Events, "Failed", "ImagePullBackOff", "ErrImagePull") {
			ev = append(ev, api.EvidenceItem{
				Source:    "event",
				Summary:   "Kubernetes emitted image pull failure events",
				Detail:    firstEventMsg(w.Events, "Failed", "ImagePullBackOff", "ErrImagePull"),
				Weight:    0.16,
				Timestamp: now,
			})
		}
		action := api.ActionRollback
		reason := fmt.Sprintf("Roll back revision %d -> %d (%s)", w.Revision, w.PreviousRevision, w.PreviousImage)
		if w.PreviousImage == "" {
			action = api.ActionNone
			reason = "No previous healthy revision available for rollback"
		}
		add(api.CauseImagePullError, fmt.Sprintf("Image pull failure on %s after deploying %s", w.Name, w.Image), action, reason, ev)
	}

	// 2. OOMKill / Memory Leak
	if oomCount > 0 || m.MemoryUtilPct >= 90 {
		ev := []api.EvidenceItem{}
		if oomCount > 0 {
			ev = append(ev, api.EvidenceItem{
				Source:    "pod",
				Summary:   fmt.Sprintf("%d pod(s) terminated with OOMKilled (exit code 137)", oomCount),
				Detail:    fmt.Sprintf("Container memory limit is %dMi", w.MemoryLimitMB),
				Weight:    0.50,
				Timestamp: now,
			})
		}
		if m.MemoryUtilPct >= 88 {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("Memory saturation at %.1f%% of limit (%dMi)", m.MemoryUtilPct, w.MemoryLimitMB),
				Weight:    0.26,
				Timestamp: now,
			})
		}
		if hasLogMatch(w.Pods, "out of memory", "oom", "heap", "cannot allocate", "memory leak") {
			ev = append(ev, api.EvidenceItem{
				Source:    "log",
				Summary:   "Container logs show memory exhaustion / GC thrashing",
				Detail:    firstLogMatch(w.Pods, "out of memory", "oom", "heap", "cannot allocate", "memory leak"),
				Weight:    0.22,
				Timestamp: now,
			})
		}
		if len(ev) > 0 {
			targetMB := int64(math.Ceil(float64(w.MemoryLimitMB)*1.5/128.0) * 128)
			action := api.ActionScaleMemory
			reason := fmt.Sprintf("Raise memory limit from %dMi to %dMi and recycle pods to stop OOMKills", w.MemoryLimitMB, targetMB)
			// If a brand-new rollout triggered instant OOM, rollback may be safer.
			if recentRollout && hasLogMatch(w.Pods, "leak", "unbounded cache") {
				action = api.ActionRollback
				reason = fmt.Sprintf("Recent rollout (%s ago) introduced unbounded memory growth; rolling back to %s", rolloutAge.Round(time.Second), w.PreviousImage)
				ev = append(ev, api.EvidenceItem{
					Source:    "rollout",
					Summary:   fmt.Sprintf("Memory leak signature correlated with revision %d (%s ago)", w.Revision, rolloutAge.Round(time.Second)),
					Weight:    0.18,
					Timestamp: w.LastRolloutAt,
				})
			}
			add(api.CauseOOMKill, fmt.Sprintf("Memory exhaustion / OOMKill loop in %s", w.Name), action, reason, ev)
		}
	}

	// 3. CrashLoopBackOff / Bad Config
	if crashCount > 0 || totalRestarts >= 3 {
		ev := []api.EvidenceItem{}
		if crashCount > 0 {
			ev = append(ev, api.EvidenceItem{
				Source:    "pod",
				Summary:   fmt.Sprintf("%d pod(s) in CrashLoopBackOff (%d total restarts)", crashCount, totalRestarts),
				Weight:    0.42,
				Timestamp: now,
			})
		}
		if hasLogMatch(w.Pods, "panic:", "fatal", "missing env", "invalid config", "connection refused", "syntax error", "key not found") {
			ev = append(ev, api.EvidenceItem{
				Source:    "log",
				Summary:   "Fatal startup/runtime error detected in container logs",
				Detail:    firstLogMatch(w.Pods, "panic:", "fatal", "missing env", "invalid config", "connection refused", "syntax error", "key not found"),
				Weight:    0.34,
				Timestamp: now,
			})
		}
		if hasEvent(w.Events, "BackOff", "Unhealthy") {
			ev = append(ev, api.EvidenceItem{
				Source:    "event",
				Summary:   "Kubernetes reported BackOff / Unhealthy readiness probes",
				Detail:    firstEventMsg(w.Events, "BackOff", "Unhealthy"),
				Weight:    0.16,
				Timestamp: now,
			})
		}
		action := api.ActionRestartPods
		reason := "Perform rolling restart to recover transient crash-looping pods"
		if recentRollout && w.PreviousImage != "" {
			action = api.ActionRollback
			reason = fmt.Sprintf("CrashLoop correlated with revision %d; roll back to %s", w.Revision, w.PreviousImage)
		}
		add(api.CauseCrashLoop, fmt.Sprintf("CrashLoopBackOff / config fault in %s", w.Name), action, reason, ev)
	}

	// 4. Node Degradation
	if hasBadNode {
		node := nodeByName[badNodeName]
		ev := []api.EvidenceItem{
			{
				Source:    "node",
				Summary:   fmt.Sprintf("Hosting node %s is degraded (ready=%v, diskPressure=%v, memPressure=%v)", node.Name, node.Ready, node.DiskPressure, node.MemoryPressure),
				Detail:    fmt.Sprintf("Node CPU %.1f%%, Memory %.1f%%", node.CPUUtilPct, node.MemUtilPct),
				Weight:    0.66,
				Timestamp: node.LastHeartbeat,
			},
		}
		if readyRatio < 1.0 {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("Only %d/%d replicas ready due to node condition", w.ReadyReplicas, w.DesiredReplicas),
				Weight:    0.24,
				Timestamp: now,
			})
		}
		add(api.CauseNodeDegradation, fmt.Sprintf("Node %s degradation impacting %s", node.Name, w.Name), api.ActionCordonNode,
			fmt.Sprintf("Cordon node %s and reschedule workloads onto healthy nodes", node.Name), ev)
	}

	// 5. Bad Rollout Regression (elevated errors/latency right after deploy)
	if recentRollout && (m.ErrorRatePct > slo.MaxErrorRatePct || m.P99LatencyMs > slo.MaxP99LatencyMs) {
		ev := []api.EvidenceItem{
			{
				Source:    "rollout",
				Summary:   fmt.Sprintf("Revision %d deployed %s ago (%s -> %s)", w.Revision, rolloutAge.Round(time.Second), w.PreviousImage, w.Image),
				Weight:    0.42,
				Timestamp: w.LastRolloutAt,
			},
		}
		if m.ErrorRatePct > slo.MaxErrorRatePct {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("HTTP 5xx error rate spiked to %.2f%% (SLO <= %.2f%%)", m.ErrorRatePct, slo.MaxErrorRatePct),
				Weight:    0.34,
				Timestamp: now,
			})
		}
		if m.P99LatencyMs > slo.MaxP99LatencyMs {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("P99 latency jumped to %.0fms (SLO <= %.0fms)", m.P99LatencyMs, slo.MaxP99LatencyMs),
				Weight:    0.20,
				Timestamp: now,
			})
		}
		if hasLogMatch(w.Pods, "null pointer", "exception", "500", "handler panic", "regression", "timeout") {
			ev = append(ev, api.EvidenceItem{
				Source:    "log",
				Summary:   "Application error burst started immediately after rollout",
				Detail:    firstLogMatch(w.Pods, "null pointer", "exception", "500", "handler panic", "regression", "timeout"),
				Weight:    0.20,
				Timestamp: now,
			})
		}
		add(api.CauseBadRollout, fmt.Sprintf("SLO regression immediately following %s revision %d rollout", w.Name, w.Revision), api.ActionRollback,
			fmt.Sprintf("Roll back Deployment %s to revision %d (%s)", w.Name, w.PreviousRevision, w.PreviousImage), ev)
	}

	// 6. Traffic Saturation (RPS surge + CPU/latency spike, no crash/rollout)
	rpsRatio := 1.0
	if w.BaselineRPS > 0 {
		rpsRatio = m.RequestRPS / w.BaselineRPS
	}
	if rpsRatio >= 1.6 || (m.CPUUtilPct >= 82 && m.P99LatencyMs > slo.MaxP99LatencyMs) {
		ev := []api.EvidenceItem{}
		if rpsRatio >= 1.6 {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("Inbound traffic surged %.1fx above baseline (%.0f -> %.0f RPS)", rpsRatio, w.BaselineRPS, m.RequestRPS),
				Weight:    0.44,
				Timestamp: now,
			})
		}
		if m.CPUUtilPct >= 80 {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("CPU utilization saturated at %.1f%%", m.CPUUtilPct),
				Weight:    0.30,
				Timestamp: now,
			})
		}
		if m.P99LatencyMs > slo.MaxP99LatencyMs {
			ev = append(ev, api.EvidenceItem{
				Source:    "metric",
				Summary:   fmt.Sprintf("Queueing latency raised P99 to %.0fms (SLO <= %.0fms)", m.P99LatencyMs, slo.MaxP99LatencyMs),
				Weight:    0.20,
				Timestamp: now,
			})
		}
		add(api.CauseTrafficSpike, fmt.Sprintf("Traffic spike saturating %s replicas", w.Name), api.ActionScaleUp,
			fmt.Sprintf("Scale %s horizontally from %d to %d replicas to absorb load", w.Name, w.DesiredReplicas, w.DesiredReplicas+2), ev)
	}

	// Fallback unknown hypothesis if SLO failed without known signature.
	if len(candidates) == 0 {
		candidates = append(candidates, api.Hypothesis{
			Category:          api.CauseUnknown,
			Summary:           fmt.Sprintf("SLO breach on %s without a high-confidence causal signature", w.Name),
			Confidence:        0.35,
			RecommendedAction: api.ActionRestartPods,
			ActionReason:      "Low-confidence anomaly; requires operator review or restart",
			Evidence: []api.EvidenceItem{
				{
					Source:    "metric",
					Summary:   fmt.Sprintf("Error=%.2f%% P99=%.0fms Ready=%d/%d", m.ErrorRatePct, m.P99LatencyMs, w.ReadyReplicas, w.DesiredReplicas),
					Weight:    0.35,
					Timestamp: now,
				},
			},
		})
	}

	// Sort by raw score descending and convert raw score into calibrated confidence [0..0.99].
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Confidence > candidates[j].Confidence
	})
	var total float64
	for _, c := range candidates {
		total += c.Confidence
	}
	for i := range candidates {
		raw := candidates[i].Confidence
		// Combine strength of evidence (sigmoid-ish) with relative dominance over competing hypotheses.
		strength := math.Min(0.98, raw/(raw+0.32))
		dominance := 1.0
		if total > 0 && len(candidates) > 1 {
			dominance = 0.45 + 0.55*(raw/total)
		}
		conf := math.Min(0.99, math.Max(0.15, strength*dominance))
		// Keep single clear strong signal high confidence.
		if len(candidates) == 1 && raw >= 0.80 {
			conf = math.Min(0.97, 0.72+0.25*math.Min(1.0, raw-0.5))
		}
		candidates[i].Confidence = math.Round(conf*100) / 100
	}

	primary := candidates[0]
	sev := classifySeverity(m, slo, readyRatio, primary.Category)
	title := fmt.Sprintf("[%s] %s (%s)", sev, primary.Summary, w.Namespace)

	return AnalysisResult{
		Anomalous:  true,
		Severity:   sev,
		Title:      title,
		Primary:    primary,
		Candidates: candidates,
	}
}

func classifySeverity(m api.MetricSnapshot, slo api.SLOSpec, readyRatio float64, cat api.RootCauseCategory) api.Severity {
	if readyRatio == 0 || m.ErrorRatePct >= 15 || cat == api.CauseImagePullError || cat == api.CauseNodeDegradation {
		return api.SeverityCritical
	}
	if m.ErrorRatePct >= slo.MaxErrorRatePct*3 || readyRatio < 0.6 || cat == api.CauseOOMKill {
		return api.SeverityHigh
	}
	if m.P99LatencyMs >= slo.MaxP99LatencyMs*1.8 || m.ErrorRatePct >= slo.MaxErrorRatePct {
		return api.SeverityMedium
	}
	return api.SeverityLow
}

func hasEvent(events []k8s.K8sEvent, reasons ...string) bool {
	return firstEventMsg(events, reasons...) != ""
}

func firstEventMsg(events []k8s.K8sEvent, reasons ...string) string {
	for _, ev := range events {
		for _, r := range reasons {
			if strings.EqualFold(ev.Reason, r) {
				return ev.Message
			}
		}
	}
	return ""
}

func hasLogMatch(pods []k8s.PodState, patterns ...string) bool {
	return firstLogMatch(pods, patterns...) != ""
}

func firstLogMatch(pods []k8s.PodState, patterns ...string) string {
	for _, p := range pods {
		for _, line := range p.RecentLogs {
			lower := strings.ToLower(line)
			for _, pat := range patterns {
				if strings.Contains(lower, pat) {
					return line
				}
			}
		}
	}
	return ""
}
