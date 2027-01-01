package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
)

func TestAnalyzeHealthyWorkload(t *testing.T) {
	a := NewAnalyzer()
	now := time.Now().UTC()
	slo := api.DefaultPolicy(false).Spec.SLO
	w := k8s.WorkloadState{
		Namespace:       "payments",
		Name:            "payments-api",
		DesiredReplicas: 3,
		ReadyReplicas:   3,
		Metrics: api.MetricSnapshot{
			ErrorRatePct:  0.2,
			P99LatencyMs:  80,
			CPUUtilPct:    35,
			MemoryUtilPct: 45,
			RequestRPS:    200,
		},
		BaselineRPS: 200,
		Pods:        []k8s.PodState{{Name: "p1", NodeName: "worker-1", Ready: true}},
	}
	res := a.Analyze(w, []k8s.NodeState{{Name: "worker-1", Ready: true}}, slo, now)
	if res.Anomalous {
		t.Fatalf("expected healthy workload, got anomalous: %+v", res)
	}
}

func TestAnalyzeAllRootCauses(t *testing.T) {
	a := NewAnalyzer()
	now := time.Now().UTC()
	slo := api.DefaultPolicy(false).Spec.SLO

	tests := []struct {
		name         string
		workload     k8s.WorkloadState
		nodes        []k8s.NodeState
		wantCategory api.RootCauseCategory
		wantAction   api.ActionType
	}{
		{
			name: "bad rollout regression",
			workload: k8s.WorkloadState{
				Namespace: "payments", Name: "api", Image: "app:v2", PreviousImage: "app:v1",
				Revision: 4, PreviousRevision: 3, LastRolloutAt: now.Add(-2 * time.Minute),
				DesiredReplicas: 3, ReadyReplicas: 3,
				Metrics: api.MetricSnapshot{ErrorRatePct: 18, P99LatencyMs: 900},
				Pods:    []k8s.PodState{{Name: "p1", NodeName: "n1", Ready: true, RecentLogs: []string{"ERROR handler panic 500"}}},
			},
			nodes:        []k8s.NodeState{{Name: "n1", Ready: true}},
			wantCategory: api.CauseBadRollout,
			wantAction:   api.ActionRollback,
		},
		{
			name: "oom kill",
			workload: k8s.WorkloadState{
				Namespace: "checkout", Name: "cart", MemoryLimitMB: 256,
				DesiredReplicas: 3, ReadyReplicas: 1,
				Metrics: api.MetricSnapshot{MemoryUtilPct: 98, ErrorRatePct: 8},
				Pods:    []k8s.PodState{{Name: "p1", NodeName: "n1", TerminationReason: "OOMKilled", ExitCode: 137, RecentLogs: []string{"FATAL out of memory"}}},
			},
			nodes:        []k8s.NodeState{{Name: "n1", Ready: true}},
			wantCategory: api.CauseOOMKill,
			wantAction:   api.ActionScaleMemory,
		},
		{
			name: "image pull backoff",
			workload: k8s.WorkloadState{
				Namespace: "auth", Name: "token", Image: "auth:missing", PreviousImage: "auth:v1",
				Revision: 2, PreviousRevision: 1, LastRolloutAt: now.Add(-1 * time.Minute),
				DesiredReplicas: 2, ReadyReplicas: 1,
				Pods:   []k8s.PodState{{Name: "p1", NodeName: "n1", WaitingReason: "ImagePullBackOff"}},
				Events: []k8s.K8sEvent{{Reason: "Failed", Message: "manifest unknown"}},
			},
			nodes:        []k8s.NodeState{{Name: "n1", Ready: true}},
			wantCategory: api.CauseImagePullError,
			wantAction:   api.ActionRollback,
		},
		{
			name: "traffic spike saturation",
			workload: k8s.WorkloadState{
				Namespace: "catalog", Name: "inv", BaselineRPS: 200, DesiredReplicas: 2, ReadyReplicas: 2,
				Metrics: api.MetricSnapshot{RequestRPS: 700, CPUUtilPct: 95, P99LatencyMs: 650, ErrorRatePct: 3},
				Pods:    []k8s.PodState{{Name: "p1", NodeName: "n1", Ready: true}},
			},
			nodes:        []k8s.NodeState{{Name: "n1", Ready: true}},
			wantCategory: api.CauseTrafficSpike,
			wantAction:   api.ActionScaleUp,
		},
		{
			name: "node degradation",
			workload: k8s.WorkloadState{
				Namespace: "search", Name: "idx", DesiredReplicas: 3, ReadyReplicas: 2,
				Metrics: api.MetricSnapshot{ErrorRatePct: 6, P99LatencyMs: 500},
				Pods:    []k8s.PodState{{Name: "p1", NodeName: "worker-2", Ready: false}},
			},
			nodes:        []k8s.NodeState{{Name: "worker-2", Ready: false, DiskPressure: true, LastHeartbeat: now}},
			wantCategory: api.CauseNodeDegradation,
			wantAction:   api.ActionCordonNode,
		},
		{
			name: "crash loop config",
			workload: k8s.WorkloadState{
				Namespace: "search", Name: "idx", DesiredReplicas: 3, ReadyReplicas: 1,
				Metrics: api.MetricSnapshot{ErrorRatePct: 25},
				Pods:    []k8s.PodState{{Name: "p1", NodeName: "n1", WaitingReason: "CrashLoopBackOff", Restarts: 8, RecentLogs: []string{"FATAL invalid config: missing env DSN"}}},
				Events:  []k8s.K8sEvent{{Reason: "BackOff", Message: "Back-off restarting"}},
			},
			nodes:        []k8s.NodeState{{Name: "n1", Ready: true}},
			wantCategory: api.CauseCrashLoop,
			wantAction:   api.ActionRestartPods,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := a.Analyze(tc.workload, tc.nodes, slo, now)
			if !res.Anomalous {
				t.Fatalf("expected anomaly")
			}
			if res.Primary.Category != tc.wantCategory {
				t.Fatalf("category = %s, want %s (candidates=%+v)", res.Primary.Category, tc.wantCategory, res.Candidates)
			}
			if res.Primary.RecommendedAction != tc.wantAction {
				t.Fatalf("action = %s, want %s", res.Primary.RecommendedAction, tc.wantAction)
			}
			if res.Primary.Confidence < 0.55 {
				t.Fatalf("expected confident diagnosis, got %.2f", res.Primary.Confidence)
			}
		})
	}
}

func TestGeneratePostmortem(t *testing.T) {
	now := time.Now().UTC()
	end := now.Add(8 * time.Second)
	inc := api.IncidentReport{
		ID: "INC-0101-001", Namespace: "payments", Workload: "api", Kind: "Deployment",
		Phase: api.PhaseResolved, Severity: api.SeverityCritical, DetectedAt: now, ResolvedAt: &end, MTTRSeconds: 8,
		RootCause: api.Hypothesis{
			Category: api.CauseBadRollout, Summary: "Bad rollout", Confidence: 0.91,
			Evidence: []api.EvidenceItem{{Source: "metric", Summary: "5xx spike", Weight: 0.34}},
		},
		Remediation: &api.RemediationRecord{Action: api.ActionRollback, Target: "payments/api", VerificationRuns: 1, VerifiedHealthy: true},
		Timeline:    []api.TimelineEntry{{Timestamp: now, Stage: "Detected", Message: "Alert fired"}},
	}
	md := GeneratePostmortem(inc)
	for _, want := range []string{"# Incident Postmortem: INC-0101-001", "payments/api", "MTTR:** `8.0s`", "Bad rollout", "5xx spike"} {
		if !strings.Contains(md, want) {
			t.Fatalf("postmortem missing %q:\n%s", want, md)
		}
	}
}
