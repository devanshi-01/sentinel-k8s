package guardrails

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

// Decision indicates how the operator should proceed with a proposed remediation.
type Decision string

const (
	DecisionAllow           Decision = "allow"
	DecisionDryRun          Decision = "dry-run"
	DecisionRequireApproval Decision = "require-approval"
	DecisionDeny            Decision = "deny"
)

// EvaluationRequest contains all context needed to gate an autonomous remediation action.
type EvaluationRequest struct {
	Namespace  string
	Workload   string
	Action     api.ActionType
	Confidence float64
	Replicas   int32
	BypassApproval bool
	Now        time.Time
}

// EvaluationResult reports the decision, guardrail notes, and whether circuit breaker tripped.
type EvaluationResult struct {
	Decision Decision
	Notes    []string
}

// Engine tracks cooldowns, sliding-hour action budget, and a circuit breaker.
type Engine struct {
	mu                  sync.Mutex
	lastActionByTarget  map[string]time.Time
	actionTimestamps    []time.Time
	consecutiveFailures int
	circuitOpenUntil    time.Time
	breakerCooldown     time.Duration
}

// New returns a Guardrail Engine.
func New() *Engine {
	return &Engine{
		lastActionByTarget: make(map[string]time.Time),
		actionTimestamps:   make([]time.Time, 0, 64),
		breakerCooldown:    90 * time.Second,
	}
}

// Evaluate applies every safety rule in strict fail-safe order.
func (e *Engine) Evaluate(policy api.RemediationPolicySpec, req EvaluationRequest) EvaluationResult {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	e.pruneOldLocked(now)
	var notes []string

	// 1. Protected namespaces are never mutated autonomously.
	if slices.Contains(policy.ProtectedNamespaces, req.Namespace) {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("namespace %q is protected by policy", req.Namespace)},
		}
	}

	// 2. Explicit target namespace allow-list (if configured).
	if len(policy.TargetNamespaces) > 0 && !slices.Contains(policy.TargetNamespaces, req.Namespace) {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("namespace %q is outside targetNamespaces", req.Namespace)},
		}
	}

	// 3. Action must be non-noop and allowed.
	if req.Action == api.ActionNone {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{"no mutating remediation action recommended"},
		}
	}
	if len(policy.AllowedActions) > 0 && !slices.Contains(policy.AllowedActions, req.Action) {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("action %q is not in allowedActions", req.Action)},
		}
	}

	// 4. Circuit breaker check (fail-safe stop after repeated verification failures).
	if now.Before(e.circuitOpenUntil) {
		remaining := e.circuitOpenUntil.Sub(now).Round(time.Second)
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("circuit breaker OPEN (%s remaining after consecutive failures)", remaining)},
		}
	}

	// 5. Minimum confidence threshold.
	if req.Confidence < policy.MinConfidence {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("RCA confidence %.0f%% below policy minConfidence %.0f%%", req.Confidence*100, policy.MinConfidence*100)},
		}
	}

	// 6. Blast-radius replica cap (except cordon-node which handles node health).
	if policy.MaxBlastRadiusReplicas > 0 && req.Action != api.ActionCordonNode && int(req.Replicas) > policy.MaxBlastRadiusReplicas {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("blast radius (%d replicas) exceeds maxBlastRadiusReplicas (%d)", req.Replicas, policy.MaxBlastRadiusReplicas)},
		}
	}

	// 7. Per-workload cooldown.
	key := req.Namespace + "/" + req.Workload
	if policy.CooldownSeconds > 0 {
		if last, ok := e.lastActionByTarget[key]; ok {
			elapsed := now.Sub(last)
			cd := time.Duration(policy.CooldownSeconds) * time.Second
			if elapsed < cd {
				return EvaluationResult{
					Decision: DecisionDeny,
					Notes:    []string{fmt.Sprintf("workload %s is in cooldown (%s remaining)", key, (cd - elapsed).Round(time.Second))},
				}
			}
		}
	}

	// 8. Global sliding-hour action budget.
	if policy.MaxActionsPerHour > 0 && len(e.actionTimestamps) >= policy.MaxActionsPerHour {
		return EvaluationResult{
			Decision: DecisionDeny,
			Notes:    []string{fmt.Sprintf("cluster-wide rate limit reached (%d/%d actions in last hour)", len(e.actionTimestamps), policy.MaxActionsPerHour)},
		}
	}

	// 9. Dry-run mode observes without mutating.
	if policy.DryRun {
		notes = append(notes, "policy dryRun=true: action simulated only")
		return EvaluationResult{Decision: DecisionDryRun, Notes: notes}
	}

	// 10. Human-in-the-loop approval gate.
	if !req.BypassApproval && slices.Contains(policy.RequireApprovalFor, req.Action) {
		notes = append(notes, fmt.Sprintf("action %q requires manual operator approval", req.Action))
		return EvaluationResult{Decision: DecisionRequireApproval, Notes: notes}
	}

	notes = append(notes, fmt.Sprintf("passed all guardrails (confidence=%.0f%%, budget=%d/%d)", req.Confidence*100, len(e.actionTimestamps)+1, policy.MaxActionsPerHour))
	return EvaluationResult{Decision: DecisionAllow, Notes: notes}
}

// RecordExecution logs a completed mutation against cooldown and rate-limit budgets.
func (e *Engine) RecordExecution(namespace, workload string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	e.pruneOldLocked(now)
	e.lastActionByTarget[namespace+"/"+workload] = now
	e.actionTimestamps = append(e.actionTimestamps, now)
	e.mu.Unlock()
}

// RecordOutcome updates circuit breaker state after post-remediation SLO verification.
// Returns true if this outcome tripped the circuit breaker open.
func (e *Engine) RecordOutcome(policy api.RemediationPolicySpec, verifiedHealthy bool, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if verifiedHealthy {
		e.consecutiveFailures = 0
		return false
	}
	e.consecutiveFailures++
	threshold := policy.CircuitBreakerFailures
	if threshold <= 0 {
		threshold = 3
	}
	if e.consecutiveFailures >= threshold {
		e.circuitOpenUntil = now.Add(e.breakerCooldown)
		e.consecutiveFailures = 0
		return true
	}
	return false
}

// ResetCircuitBreaker manually closes an open circuit breaker.
func (e *Engine) ResetCircuitBreaker() {
	e.mu.Lock()
	e.consecutiveFailures = 0
	e.circuitOpenUntil = time.Time{}
	e.mu.Unlock()
}

// Status returns live guardrail status for policy status reporting.
func (e *Engine) Status(now time.Time) api.RemediationPolicyStatus {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneOldLocked(now)
	open := now.Before(e.circuitOpenUntil)
	return api.RemediationPolicyStatus{
		Active:              true,
		CircuitBreakerOpen:  open,
		CircuitBreakerUntil: e.circuitOpenUntil,
		ConsecutiveFailures: e.consecutiveFailures,
		ActionsLastHour:     len(e.actionTimestamps),
		LastEvaluated:       now,
	}
}

func (e *Engine) pruneOldLocked(now time.Time) {
	cutoff := now.Add(-1 * time.Hour)
	kept := e.actionTimestamps[:0]
	for _, ts := range e.actionTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.actionTimestamps = kept
}
