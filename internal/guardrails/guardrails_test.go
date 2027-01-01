package guardrails

import (
	"testing"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

func TestGuardrailRules(t *testing.T) {
	g := New()
	pol := api.DefaultPolicy(false).Spec
	now := time.Now().UTC()

	// Protected namespace blocked
	res := g.Evaluate(pol, EvaluationRequest{Namespace: "kube-system", Workload: "coredns", Action: api.ActionRollback, Confidence: 0.95, Replicas: 2, Now: now})
	if res.Decision != DecisionDeny {
		t.Fatalf("expected deny for protected namespace, got %s", res.Decision)
	}

	// Low confidence blocked
	res = g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.30, Replicas: 2, Now: now})
	if res.Decision != DecisionDeny {
		t.Fatalf("expected deny for low confidence, got %s", res.Decision)
	}

	// Blast radius exceeded
	res = g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.90, Replicas: 50, Now: now})
	if res.Decision != DecisionDeny {
		t.Fatalf("expected deny for blast radius, got %s", res.Decision)
	}

	// Normal allowed + cooldown enforced
	res = g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.90, Replicas: 3, Now: now})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow, got %s (%v)", res.Decision, res.Notes)
	}
	g.RecordExecution("payments", "api", now)
	res = g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.90, Replicas: 3, Now: now.Add(2 * time.Second)})
	if res.Decision != DecisionDeny {
		t.Fatalf("expected cooldown deny, got %s", res.Decision)
	}

	// Dry-run mode
	dryPol := pol
	dryPol.DryRun = true
	res = g.Evaluate(dryPol, EvaluationRequest{Namespace: "checkout", Workload: "cart", Action: api.ActionScaleUp, Confidence: 0.9, Replicas: 3, Now: now})
	if res.Decision != DecisionDryRun {
		t.Fatalf("expected dry-run, got %s", res.Decision)
	}

	// Approval gate
	appPol := pol
	appPol.RequireApprovalFor = []api.ActionType{api.ActionRollback}
	res = g.Evaluate(appPol, EvaluationRequest{Namespace: "checkout", Workload: "cart", Action: api.ActionRollback, Confidence: 0.9, Replicas: 3, Now: now})
	if res.Decision != DecisionRequireApproval {
		t.Fatalf("expected require-approval, got %s", res.Decision)
	}
}

func TestCircuitBreakerTripsAndResets(t *testing.T) {
	g := New()
	pol := api.DefaultPolicy(false).Spec
	pol.CircuitBreakerFailures = 2
	now := time.Now().UTC()

	if g.RecordOutcome(pol, false, now) {
		t.Fatalf("should not trip on first failure")
	}
	if !g.RecordOutcome(pol, false, now.Add(time.Second)) {
		t.Fatalf("expected circuit breaker to trip on second consecutive failure")
	}
	res := g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.95, Replicas: 2, Now: now.Add(2 * time.Second)})
	if res.Decision != DecisionDeny {
		t.Fatalf("expected open circuit breaker to deny, got %s", res.Decision)
	}
	g.ResetCircuitBreaker()
	res = g.Evaluate(pol, EvaluationRequest{Namespace: "payments", Workload: "api", Action: api.ActionRollback, Confidence: 0.95, Replicas: 2, Now: now.Add(3 * time.Second)})
	if res.Decision != DecisionAllow {
		t.Fatalf("expected allow after breaker reset, got %s", res.Decision)
	}
}
