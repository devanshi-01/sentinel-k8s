package operator

import (
	"context"
	"testing"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/config"
	"github.com/k8s-sentinel/sentinel/internal/guardrails"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
	"github.com/k8s-sentinel/sentinel/internal/metrics"
	"github.com/k8s-sentinel/sentinel/internal/store"
)

func newTestHarness(dryRun bool) (*Controller, *k8s.Simulator, *store.Store, *guardrails.Engine) {
	pol := api.DefaultPolicy(dryRun)
	sim := k8s.NewSimulator(pol)
	st := store.New(pol, 200)
	g := guardrails.New()
	m := metrics.New()
	cfg := config.Config{
		Mode:              config.ModeSimulate,
		ReconcileInterval: time.Second,
		VerifyWindow:      5 * time.Millisecond,
		VerifyAttempts:    2,
		AutoInjectDemo:    false,
	}
	ctrl := New(cfg, sim, st, g, m, nil, nil)
	return ctrl, sim, st, g
}

func TestAutoResolveBadRollout(t *testing.T) {
	ctrl, sim, st, _ := newTestHarness(false)
	if err := sim.InjectFault("payments", "payments-api", k8s.FaultBadRollout); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	incs := st.ListIncidents()
	if len(incs) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(incs))
	}
	if incs[0].Phase != api.PhaseResolved {
		t.Fatalf("expected Resolved, got %s", incs[0].Phase)
	}
	if incs[0].RootCause.Category != api.CauseBadRollout {
		t.Fatalf("expected bad-rollout, got %s", incs[0].RootCause.Category)
	}
	if incs[0].Postmortem == "" {
		t.Fatalf("expected generated postmortem")
	}
}

func TestDeceptiveRolloutReverts(t *testing.T) {
	ctrl, sim, st, _ := newTestHarness(false)
	if err := sim.InjectFault("payments", "ledger-worker", k8s.FaultDeceptiveRollout); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	incs := st.ListIncidents()
	if len(incs) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(incs))
	}
	if incs[0].Phase != api.PhaseRolledBack {
		t.Fatalf("expected Reverted phase after failed SLO verification, got %s", incs[0].Phase)
	}
	if !incs[0].Remediation.Reverted {
		t.Fatalf("expected remediation.Reverted=true")
	}
}

func TestProtectedNamespaceBlocked(t *testing.T) {
	ctrl, sim, st, _ := newTestHarness(false)
	if err := sim.InjectFault("kube-system", "coredns", k8s.FaultBadRollout); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	incs := st.ListIncidents()
	if len(incs) != 1 {
		t.Fatalf("expected 1 suppressed incident, got %d", len(incs))
	}
	if incs[0].Phase != api.PhaseSuppressed {
		t.Fatalf("expected Suppressed for kube-system, got %s", incs[0].Phase)
	}
}

func TestDryRunDoesNotMutate(t *testing.T) {
	ctrl, sim, st, _ := newTestHarness(true)
	if err := sim.InjectFault("checkout", "cart-service", k8s.FaultOOMLeak); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	incs := st.ListIncidents()
	if len(incs) != 1 || incs[0].Phase != api.PhaseDryRun {
		t.Fatalf("expected DryRun incident, got %+v", incs)
	}
	w, _ := sim.GetWorkload(context.Background(), "checkout", "cart-service")
	if w.ActiveFault != k8s.FaultOOMLeak {
		t.Fatalf("expected dry-run not to mutate faulted workload")
	}
}
