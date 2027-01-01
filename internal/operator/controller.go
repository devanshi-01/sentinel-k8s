package operator

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/config"
	"github.com/k8s-sentinel/sentinel/internal/engine"
	"github.com/k8s-sentinel/sentinel/internal/guardrails"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
	"github.com/k8s-sentinel/sentinel/internal/metrics"
	"github.com/k8s-sentinel/sentinel/internal/notify"
	"github.com/k8s-sentinel/sentinel/internal/store"
)

// Controller runs the continuous Kubernetes reconciliation loop with RCA, guardrails,
// remediation execution, post-action SLO verification, and automatic rollback-of-rollback.
type Controller struct {
	reconcileMu sync.Mutex
	cfg         config.Config
	backend     k8s.ClusterBackend
	store       *store.Store
	analyzer    *engine.Analyzer
	guards      *guardrails.Engine
	metrics     *metrics.Registry
	notifier    *notify.Notifier
	logger      *slog.Logger
}

func New(
	cfg config.Config,
	backend k8s.ClusterBackend,
	st *store.Store,
	guards *guardrails.Engine,
	reg *metrics.Registry,
	notifier *notify.Notifier,
	logger *slog.Logger,
) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	return &Controller{
		cfg:      cfg,
		backend:  backend,
		store:    st,
		analyzer: engine.NewAnalyzer(),
		guards:   guards,
		metrics:  reg,
		notifier: notifier,
		logger:   logger,
	}
}

// Run blocks until ctx is canceled, executing reconciliation on every interval.
func (c *Controller) Run(ctx context.Context) error {
	ticker := time.NewTicker(c.cfg.ReconcileInterval)
	defer ticker.Stop()

	c.logger.Info("sentinel operator loop started",
		"mode", c.backend.Mode(),
		"interval", c.cfg.ReconcileInterval,
		"auto_inject", c.cfg.AutoInjectDemo)

	if err := c.ReconcileOnce(ctx); err != nil {
		c.logger.Warn("initial reconcile failed", "err", err)
	}

	for {
		select {
		case <-ctx.Done():
			c.logger.Info("sentinel operator loop stopping")
			return nil
		case <-ticker.C:
			if inj, ok := c.backend.(k8s.FaultInjector); ok {
				inj.TickSimulation()
				if c.cfg.AutoInjectDemo {
					if ns, wl, fault, did := inj.AutoInjectNext(); did {
						c.store.AppendAudit(api.AuditEvent{
							Type:      "inject",
							Namespace: ns,
							Workload:  wl,
							Message:   fmt.Sprintf("Simulator injected fault scenario %q", fault),
							Outcome:   "warn",
						})
					}
				}
			}
			if err := c.ReconcileOnce(ctx); err != nil {
				c.logger.Error("reconcile cycle failed", "err", err)
			}
		}
	}
}

// ReconcileOnce runs a single cluster observation + analysis + guarded remediation pass.
func (c *Controller) ReconcileOnce(ctx context.Context) error {
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()

	snap, err := c.backend.Snapshot(ctx, c.cfg.Namespace)
	if err != nil {
		c.metrics.IncReconcile(true)
		return err
	}
	c.metrics.IncReconcile(false)
	c.store.SetSnapshot(snap)

	now := time.Now().UTC()
	polStatus := c.guards.Status(now)
	c.metrics.SetCircuitBreaker(polStatus.CircuitBreakerOpen)

	policy := c.store.UpdatePolicy(func(p *api.RemediationPolicy) {
		p.Status = polStatus
	})

	activeCount := 0
	for _, w := range snap.Workloads {
		if _, hasActive := c.store.ActiveIncidentFor(w.Namespace, w.Name); hasActive {
			activeCount++
			continue
		}
		res := c.analyzer.Analyze(w, snap.Nodes, policy.Spec.SLO, now)
		if !res.Anomalous {
			continue
		}
		if c.store.RecentIncidentFor(w.Namespace, w.Name, res.Primary.Category, 30*time.Second, now) {
			continue
		}
		activeCount++
		c.handleAnomaly(ctx, w, snap.Nodes, policy, res, now)
	}
	c.metrics.SetActiveIncidents(activeCount)
	return nil
}

func (c *Controller) handleAnomaly(
	ctx context.Context,
	w k8s.WorkloadState,
	nodes []k8s.NodeState,
	policy api.RemediationPolicy,
	res engine.AnalysisResult,
	now time.Time,
) {
	inc := api.IncidentReport{
		TypeMeta: api.TypeMeta{APIVersion: api.Group + "/" + api.Version, Kind: "IncidentReport"},
		ObjectMeta: api.ObjectMeta{
			Namespace:         w.Namespace,
			CreationTimestamp: now,
		},
		ID:         c.store.NextIncidentID(),
		Namespace:  w.Namespace,
		Workload:   w.Name,
		Kind:       w.Kind,
		Phase:      api.PhaseAnalyzing,
		Severity:   res.Severity,
		Title:      res.Title,
		RootCause:  res.Primary,
		Candidates: res.Candidates,
		PreMetrics: w.Metrics,
		DetectedAt: now,
		Timeline: []api.TimelineEntry{
			{Timestamp: now, Stage: "Detected", Message: res.Title, Severity: "error"},
			{Timestamp: now, Stage: "RCA", Message: fmt.Sprintf("Top hypothesis: %s (confidence %.0f%%, %d evidence signals)", res.Primary.Category, res.Primary.Confidence*100, len(res.Primary.Evidence)), Severity: "info"},
		},
	}
	c.metrics.IncIncident(string(res.Primary.Category), string(res.Severity))
	c.store.AppendAudit(api.AuditEvent{
		Type:       "rca",
		IncidentID: inc.ID,
		Namespace:  w.Namespace,
		Workload:   w.Name,
		Message:    fmt.Sprintf("Root cause %s (%.0f%%) -> recommend %s", res.Primary.Category, res.Primary.Confidence*100, res.Primary.RecommendedAction),
		Outcome:    "ok",
	})

	// Evaluate safety guardrails before any mutation.
	eval := c.guards.Evaluate(policy.Spec, guardrails.EvaluationRequest{
		Namespace:  w.Namespace,
		Workload:   w.Name,
		Action:     res.Primary.RecommendedAction,
		Confidence: res.Primary.Confidence,
		Replicas:   w.DesiredReplicas,
		Now:        now,
	})

	switch eval.Decision {
	case guardrails.DecisionDeny:
		inc.Phase = api.PhaseSuppressed
		inc.Remediation = &api.RemediationRecord{
			Action:         res.Primary.RecommendedAction,
			Target:         w.Namespace + "/" + w.Name,
			ExecutedAt:     now,
			GuardrailNotes: eval.Notes,
		}
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: now, Stage: "Guardrail", Message: "Blocked: " + strings.Join(eval.Notes, "; "), Severity: "warn",
		})
		inc.Postmortem = engine.GeneratePostmortem(inc)
		c.store.SaveIncident(inc)
		c.metrics.IncGuardrailBlock(string(res.Primary.RecommendedAction))
		c.store.AppendAudit(api.AuditEvent{
			Type:       "guardrail",
			IncidentID: inc.ID,
			Namespace:  w.Namespace,
			Workload:   w.Name,
			Message:    strings.Join(eval.Notes, "; "),
			Outcome:    "blocked",
		})
		return

	case guardrails.DecisionDryRun:
		inc.Phase = api.PhaseDryRun
		inc.Remediation = &api.RemediationRecord{
			Action:         res.Primary.RecommendedAction,
			Target:         w.Namespace + "/" + w.Name,
			ExecutedAt:     now,
			DryRun:         true,
			GuardrailNotes: eval.Notes,
		}
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: now, Stage: "DryRun", Message: fmt.Sprintf("Would execute %s (%s)", res.Primary.RecommendedAction, res.Primary.ActionReason), Severity: "info",
		})
		inc.Postmortem = engine.GeneratePostmortem(inc)
		c.store.SaveIncident(inc)
		c.store.AppendAudit(api.AuditEvent{
			Type:       "action",
			IncidentID: inc.ID,
			Namespace:  w.Namespace,
			Workload:   w.Name,
			Message:    fmt.Sprintf("DRY-RUN would run %s", res.Primary.RecommendedAction),
			Outcome:    "warn",
		})
		return

	case guardrails.DecisionRequireApproval:
		inc.Phase = api.PhaseAwaitingApprove
		inc.Remediation = &api.RemediationRecord{
			Action:         res.Primary.RecommendedAction,
			Target:         w.Namespace + "/" + w.Name,
			GuardrailNotes: eval.Notes,
		}
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: now, Stage: "Approval", Message: "Awaiting human operator approval for " + string(res.Primary.RecommendedAction), Severity: "warn",
		})
		c.store.SaveIncident(inc)
		c.store.AppendAudit(api.AuditEvent{
			Type:       "approval",
			IncidentID: inc.ID,
			Namespace:  w.Namespace,
			Workload:   w.Name,
			Message:    fmt.Sprintf("Paused for approval: %s", res.Primary.RecommendedAction),
			Outcome:    "warn",
		})
		go c.notifier.SendIncident(context.Background(), inc)
		return

	case guardrails.DecisionAllow:
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: now, Stage: "Guardrail", Message: strings.Join(eval.Notes, "; "), Severity: "info",
		})
		c.executeAndVerify(ctx, inc, w, nodes, policy, eval.Notes)
	}
}

// ApproveIncident lets a human operator approve a paused AwaitingApproval incident.
func (c *Controller) ApproveIncident(ctx context.Context, incidentID string) (api.IncidentReport, error) {
	inc, ok := c.store.GetIncident(incidentID)
	if !ok {
		return api.IncidentReport{}, fmt.Errorf("incident %s not found", incidentID)
	}
	if inc.Phase != api.PhaseAwaitingApprove {
		return api.IncidentReport{}, fmt.Errorf("incident %s is in phase %s, not AwaitingApproval", incidentID, inc.Phase)
	}
	w, err := c.backend.GetWorkload(ctx, inc.Namespace, inc.Workload)
	if err != nil {
		return api.IncidentReport{}, err
	}
	snap, err := c.backend.Snapshot(ctx, inc.Namespace)
	if err != nil {
		return api.IncidentReport{}, err
	}
	policy := c.store.GetPolicy()
	inc.Timeline = append(inc.Timeline, api.TimelineEntry{
		Timestamp: time.Now().UTC(), Stage: "Approval", Message: "Operator approved autonomous remediation", Severity: "info",
	})
	c.store.AppendAudit(api.AuditEvent{
		Type:       "approval",
		IncidentID: inc.ID,
		Namespace:  inc.Namespace,
		Workload:   inc.Workload,
		Message:    "Human operator approved " + string(inc.RootCause.RecommendedAction),
		Outcome:    "ok",
	})
	go c.executeAndVerify(context.Background(), inc, w, snap.Nodes, policy, []string{"approved by human operator"})
	return inc, nil
}

// RejectIncident dismisses a paused AwaitingApproval incident without mutating the cluster.
func (c *Controller) RejectIncident(incidentID string) (api.IncidentReport, error) {
	inc, ok := c.store.GetIncident(incidentID)
	if !ok {
		return api.IncidentReport{}, fmt.Errorf("incident %s not found", incidentID)
	}
	now := time.Now().UTC()
	inc.Phase = api.PhaseSuppressed
	inc.ResolvedAt = &now
	inc.Timeline = append(inc.Timeline, api.TimelineEntry{
		Timestamp: now, Stage: "Approval", Message: "Operator rejected remediation; observe only", Severity: "warn",
	})
	inc.Postmortem = engine.GeneratePostmortem(inc)
	c.store.SaveIncident(inc)
	c.store.AppendAudit(api.AuditEvent{
		Type:       "approval",
		IncidentID: inc.ID,
		Namespace:  inc.Namespace,
		Workload:   inc.Workload,
		Message:    "Human operator rejected remediation",
		Outcome:    "blocked",
	})
	return inc, nil
}

func (c *Controller) executeAndVerify(
	ctx context.Context,
	inc api.IncidentReport,
	w k8s.WorkloadState,
	nodes []k8s.NodeState,
	policy api.RemediationPolicy,
	notes []string,
) {
	now := time.Now().UTC()
	action := inc.RootCause.RecommendedAction
	target := w.Namespace + "/" + w.Name
	inc.Phase = api.PhaseRemediating
	inc.Remediation = &api.RemediationRecord{
		Action:         action,
		Target:         target,
		ExecutedAt:     now,
		GuardrailNotes: notes,
	}
	c.store.SaveIncident(inc)

	var (
		snap api.ActionSnapshot
		err  error
	)
	switch action {
	case api.ActionRollback:
		snap, err = c.backend.RollbackDeployment(ctx, w.Namespace, w.Name)
	case api.ActionScaleUp:
		snap, err = c.backend.ScaleDeployment(ctx, w.Namespace, w.Name, w.DesiredReplicas+2)
	case api.ActionScaleMemory:
		newMem := int64(math.Ceil(float64(w.MemoryLimitMB)*1.5/128.0) * 128)
		snap, err = c.backend.UpdateMemoryLimit(ctx, w.Namespace, w.Name, newMem)
	case api.ActionRestartPods:
		snap, err = c.backend.RestartDeployment(ctx, w.Namespace, w.Name)
	case api.ActionCordonNode:
		nodeName := findDegradedNode(w, nodes)
		target = "node/" + nodeName
		inc.Remediation.Target = target
		snap, err = c.backend.CordonNode(ctx, nodeName)
	default:
		err = fmt.Errorf("unsupported action %q", action)
	}

	if err != nil {
		failTime := time.Now().UTC()
		inc.Phase = api.PhaseFailed
		inc.ResolvedAt = &failTime
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: failTime, Stage: "Remediate", Message: "Execution failed: " + err.Error(), Severity: "error",
		})
		inc.Postmortem = engine.GeneratePostmortem(inc)
		c.store.SaveIncident(inc)
		c.metrics.IncRemediation(string(action), "error")
		c.store.AppendAudit(api.AuditEvent{
			Type: "action", IncidentID: inc.ID, Namespace: w.Namespace, Workload: w.Name,
			Message: fmt.Sprintf("Failed %s: %v", action, err), Outcome: "fail",
		})
		return
	}

	c.guards.RecordExecution(w.Namespace, w.Name, now)
	inc.Remediation.Snapshot = snap
	inc.Phase = api.PhaseVerifying
	inc.Timeline = append(inc.Timeline, api.TimelineEntry{
		Timestamp: time.Now().UTC(), Stage: "Remediated", Message: fmt.Sprintf("Executed %s on %s — entering SLO verification", action, target), Severity: "info",
	})
	c.store.SaveIncident(inc)
	c.store.AppendAudit(api.AuditEvent{
		Type: "action", IncidentID: inc.ID, Namespace: w.Namespace, Workload: w.Name,
		Message: fmt.Sprintf("Executed %s on %s", action, target), Outcome: "ok",
	})

	// Run post-remediation SLO verification probes.
	attempts := c.cfg.VerifyAttempts
	if attempts <= 0 {
		attempts = 3
	}
	healthy := false
	var postMetrics api.MetricSnapshot
	for i := 1; i <= attempts; i++ {
		if c.cfg.VerifyWindow > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(c.cfg.VerifyWindow):
			}
		}
		inc.Remediation.VerificationRuns = i
		cur, gerr := c.backend.GetWorkload(ctx, w.Namespace, w.Name)
		if gerr != nil {
			continue
		}
		postMetrics = cur.Metrics
		readyRatio := 1.0
		if cur.DesiredReplicas > 0 {
			readyRatio = float64(cur.ReadyReplicas) / float64(cur.DesiredReplicas)
		}
		if cur.Metrics.ErrorRatePct <= policy.Spec.SLO.MaxErrorRatePct &&
			cur.Metrics.P99LatencyMs <= policy.Spec.SLO.MaxP99LatencyMs &&
			readyRatio >= policy.Spec.SLO.MinReadyRatio {
			healthy = true
			break
		}
	}

	doneAt := time.Now().UTC()
	inc.PostMetrics = postMetrics
	inc.ResolvedAt = &doneAt
	inc.MTTRSeconds = math.Round(doneAt.Sub(inc.DetectedAt).Seconds()*10) / 10
	inc.Remediation.VerifiedHealthy = healthy

	if healthy {
		inc.Phase = api.PhaseResolved
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: doneAt, Stage: "Verified",
			Message: fmt.Sprintf("SLO restored after %d probe(s) (err=%.2f%%, p99=%.0fms, MTTR=%.1fs)", inc.Remediation.VerificationRuns, postMetrics.ErrorRatePct, postMetrics.P99LatencyMs, inc.MTTRSeconds),
			Severity: "success",
		})
		c.guards.RecordOutcome(policy.Spec, true, doneAt)
		c.metrics.IncRemediation(string(action), "resolved")
		c.metrics.ObserveMTTR(inc.MTTRSeconds)
		c.store.AppendAudit(api.AuditEvent{
			Type: "verify", IncidentID: inc.ID, Namespace: w.Namespace, Workload: w.Name,
			Message: fmt.Sprintf("SLO verified healthy (MTTR %.1fs)", inc.MTTRSeconds), Outcome: "ok",
		})
	} else {
		// Automatic rollback-of-rollback safety mechanism!
		inc.Phase = api.PhaseRolledBack
		inc.Remediation.Reverted = true
		inc.Remediation.RevertReason = fmt.Sprintf("SLO remained breached after %d probes (err=%.2f%%, p99=%.0fms)", attempts, postMetrics.ErrorRatePct, postMetrics.P99LatencyMs)
		if rerr := c.backend.RevertSnapshot(ctx, w.Namespace, w.Name, snap); rerr != nil {
			inc.Remediation.RevertReason += " (revert err: " + rerr.Error() + ")"
		}
		inc.Timeline = append(inc.Timeline, api.TimelineEntry{
			Timestamp: doneAt, Stage: "Reverted",
			Message: "SLO failed verification — automatically reverted mutation: " + inc.Remediation.RevertReason,
			Severity: "error",
		})
		tripped := c.guards.RecordOutcome(policy.Spec, false, doneAt)
		c.metrics.IncRemediation(string(action), "reverted")
		c.store.AppendAudit(api.AuditEvent{
			Type: "revert", IncidentID: inc.ID, Namespace: w.Namespace, Workload: w.Name,
			Message: "Reverted mutation after failed SLO verification", Outcome: "warn",
		})
		if tripped {
			c.metrics.SetCircuitBreaker(true)
			c.store.AppendAudit(api.AuditEvent{
				Type: "circuit", IncidentID: inc.ID, Namespace: w.Namespace, Workload: w.Name,
				Message: "Circuit breaker TRIPPED OPEN after consecutive verification failures", Outcome: "fail",
			})
		}
	}

	inc.Postmortem = engine.GeneratePostmortem(inc)
	c.store.SaveIncident(inc)
	_ = c.backend.RecordIncidentReport(ctx, inc)
	go c.notifier.SendIncident(context.Background(), inc)
}

func findDegradedNode(w k8s.WorkloadState, nodes []k8s.NodeState) string {
	nodeMap := make(map[string]k8s.NodeState, len(nodes))
	for _, n := range nodes {
		nodeMap[n.Name] = n
	}
	for _, p := range w.Pods {
		if n, ok := nodeMap[p.NodeName]; ok && (!n.Ready || n.DiskPressure || n.MemoryPressure) {
			return n.Name
		}
	}
	if len(w.Pods) > 0 {
		return w.Pods[0].NodeName
	}
	return "unknown"
}
