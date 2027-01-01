package api

import "time"

const (
	Group   = "sentinel.devops.io"
	Version = "v1alpha1"
)

// RootCauseCategory classifies the dominant failure mechanism inferred by the RCA engine.
type RootCauseCategory string

const (
	CauseBadRollout      RootCauseCategory = "bad-rollout"
	CauseOOMKill         RootCauseCategory = "oom-kill"
	CauseCrashLoop       RootCauseCategory = "crash-loop-config"
	CauseImagePullError  RootCauseCategory = "image-pull-error"
	CauseTrafficSpike    RootCauseCategory = "traffic-saturation"
	CauseNodeDegradation RootCauseCategory = "node-degradation"
	CauseUnknown         RootCauseCategory = "unknown"
)

// ActionType enumerates autonomous remediation actions Sentinel can perform.
type ActionType string

const (
	ActionRollback     ActionType = "rollback-deployment"
	ActionScaleUp      ActionType = "scale-up-deployment"
	ActionScaleMemory  ActionType = "bump-memory-limit"
	ActionRestartPods  ActionType = "rolling-restart"
	ActionCordonNode   ActionType = "cordon-and-drain-node"
	ActionRevertAction ActionType = "revert-remediation"
	ActionNone         ActionType = "observe-only"
)

// IncidentPhase captures the lifecycle state machine of an incident.
type IncidentPhase string

const (
	PhaseDetected        IncidentPhase = "Detected"
	PhaseAnalyzing       IncidentPhase = "Analyzing"
	PhaseAwaitingApprove IncidentPhase = "AwaitingApproval"
	PhaseRemediating     IncidentPhase = "Remediating"
	PhaseVerifying       IncidentPhase = "Verifying"
	PhaseResolved        IncidentPhase = "Resolved"
	PhaseRolledBack      IncidentPhase = "Reverted"
	PhaseSuppressed      IncidentPhase = "Suppressed"
	PhaseDryRun          IncidentPhase = "DryRun"
	PhaseFailed          IncidentPhase = "Failed"
)

// Severity describes incident urgency.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// TypeMeta mirrors Kubernetes API TypeMeta.
type TypeMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// ObjectMeta mirrors essential Kubernetes ObjectMeta fields.
type ObjectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	CreationTimestamp time.Time         `json:"creationTimestamp,omitempty"`
}

// RemediationPolicy mirrors the RemediationPolicy CRD (sentinel.devops.io/v1alpha1).
type RemediationPolicy struct {
	TypeMeta   `json:",inline"`
	ObjectMeta `json:"metadata"`
	Spec       RemediationPolicySpec   `json:"spec"`
	Status     RemediationPolicyStatus `json:"status,omitempty"`
}

type RemediationPolicySpec struct {
	// DryRun prevents mutating actions while running full RCA and audit logging.
	DryRun bool `json:"dryRun"`
	// TargetNamespaces restricts remediation scope; empty means all non-protected namespaces.
	TargetNamespaces []string `json:"targetNamespaces,omitempty"`
	// ProtectedNamespaces are never mutated autonomously (e.g. kube-system).
	ProtectedNamespaces []string `json:"protectedNamespaces,omitempty"`
	// AllowedActions limits which autonomous remediation verbs are permitted.
	AllowedActions []ActionType `json:"allowedActions"`
	// RequireApprovalFor lists actions that pause in AwaitingApproval until approved via API/UI.
	RequireApprovalFor []ActionType `json:"requireApprovalFor,omitempty"`
	// MinConfidence is the minimum RCA confidence [0..1] required before auto-remediation.
	MinConfidence float64 `json:"minConfidence"`
	// CooldownSeconds is the minimum wait between actions on the same workload.
	CooldownSeconds int `json:"cooldownSeconds"`
	// MaxActionsPerHour caps total cluster-wide automated mutations per sliding hour.
	MaxActionsPerHour int `json:"maxActionsPerHour"`
	// MaxBlastRadiusReplicas caps the replica count that can be mutated autonomously.
	MaxBlastRadiusReplicas int `json:"maxBlastRadiusReplicas"`
	// CircuitBreakerFailures trips the circuit breaker after N consecutive failed verifications.
	CircuitBreakerFailures int `json:"circuitBreakerFailures"`
	// SLO defines acceptable post-remediation health bounds.
	SLO SLOSpec `json:"slo"`
}

type SLOSpec struct {
	MaxErrorRatePct float64 `json:"maxErrorRatePct"`
	MaxP99LatencyMs float64 `json:"maxP99LatencyMs"`
	MinReadyRatio   float64 `json:"minReadyRatio"`
}

type RemediationPolicyStatus struct {
	Active              bool      `json:"active"`
	CircuitBreakerOpen  bool      `json:"circuitBreakerOpen"`
	CircuitBreakerUntil time.Time `json:"circuitBreakerUntil,omitempty"`
	ConsecutiveFailures int       `json:"consecutiveFailures"`
	ActionsLastHour     int       `json:"actionsLastHour"`
	LastEvaluated       time.Time `json:"lastEvaluated,omitempty"`
}

// DefaultPolicy returns a safe production-ready RemediationPolicy.
func DefaultPolicy(dryRun bool) RemediationPolicy {
	return RemediationPolicy{
		TypeMeta: TypeMeta{
			APIVersion: Group + "/" + Version,
			Kind:       "RemediationPolicy",
		},
		ObjectMeta: ObjectMeta{
			Name:      "default-policy",
			Namespace: "sentinel-system",
		},
		Spec: RemediationPolicySpec{
			DryRun:                 dryRun,
			ProtectedNamespaces:    []string{"kube-system", "kube-public", "kube-node-lease", "sentinel-system"},
			AllowedActions:         []ActionType{ActionRollback, ActionScaleUp, ActionScaleMemory, ActionRestartPods, ActionCordonNode},
			RequireApprovalFor:     []ActionType{},
			MinConfidence:          0.65,
			CooldownSeconds:        20,
			MaxActionsPerHour:      30,
			MaxBlastRadiusReplicas: 10,
			CircuitBreakerFailures: 3,
			SLO: SLOSpec{
				MaxErrorRatePct: 2.0,
				MaxP99LatencyMs: 350.0,
				MinReadyRatio:   0.80,
			},
		},
		Status: RemediationPolicyStatus{Active: true},
	}
}

// EvidenceItem represents one correlated observability signal used in RCA.
type EvidenceItem struct {
	Source    string    `json:"source"` // metric, event, log, rollout, node
	Summary   string    `json:"summary"`
	Detail    string    `json:"detail,omitempty"`
	Weight    float64   `json:"weight"` // contribution to hypothesis score
	Timestamp time.Time `json:"timestamp"`
}

// Hypothesis is a ranked root-cause explanation produced by the RCA engine.
type Hypothesis struct {
	Category          RootCauseCategory `json:"category"`
	Summary           string            `json:"summary"`
	Confidence        float64           `json:"confidence"` // normalized 0..1
	RecommendedAction ActionType        `json:"recommendedAction"`
	ActionReason      string            `json:"actionReason"`
	Evidence          []EvidenceItem    `json:"evidence"`
}

// TimelineEntry captures one chronological step in an incident lifecycle.
type TimelineEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Stage     string    `json:"stage"`
	Message   string    `json:"message"`
	Severity  string    `json:"severity"` // info, warn, error, success
}

// ActionSnapshot stores pre-remediation workload state so Sentinel can execute rollback-of-rollback.
type ActionSnapshot struct {
	PreviousImage    string `json:"previousImage,omitempty"`
	PreviousReplicas int32  `json:"previousReplicas,omitempty"`
	PreviousMemoryMB int64  `json:"previousMemoryMB,omitempty"`
	PreviousRevision int64  `json:"previousRevision,omitempty"`
	NodeName         string `json:"nodeName,omitempty"`
}

// RemediationRecord captures the execution and verification outcome of an action.
type RemediationRecord struct {
	Action           ActionType     `json:"action"`
	Target           string         `json:"target"`
	ExecutedAt       time.Time      `json:"executedAt"`
	DryRun           bool           `json:"dryRun"`
	GuardrailNotes   []string       `json:"guardrailNotes,omitempty"`
	Snapshot         ActionSnapshot `json:"snapshot,omitempty"`
	VerificationRuns int            `json:"verificationRuns"`
	VerifiedHealthy  bool           `json:"verifiedHealthy"`
	Reverted         bool           `json:"reverted"`
	RevertReason     string         `json:"revertReason,omitempty"`
}

// MetricSnapshot captures point-in-time SLO telemetry for a workload.
type MetricSnapshot struct {
	ErrorRatePct    float64   `json:"errorRatePct"`
	P99LatencyMs    float64   `json:"p99LatencyMs"`
	CPUUtilPct      float64   `json:"cpuUtilPct"`
	MemoryUtilPct   float64   `json:"memoryUtilPct"`
	RequestRPS      float64   `json:"requestRPS"`
	ReadyReplicas   int32     `json:"readyReplicas"`
	DesiredReplicas int32     `json:"desiredReplicas"`
	Timestamp       time.Time `json:"timestamp"`
}

// IncidentReport mirrors the IncidentReport CRD (sentinel.devops.io/v1alpha1).
type IncidentReport struct {
	TypeMeta   `json:",inline"`
	ObjectMeta `json:"metadata"`
	ID         string               `json:"id"`
	Namespace  string               `json:"namespace"`
	Workload   string               `json:"workload"`
	Kind       string               `json:"workloadKind"`
	Phase      IncidentPhase        `json:"phase"`
	Severity   Severity             `json:"severity"`
	Title      string               `json:"title"`
	RootCause  Hypothesis           `json:"rootCause"`
	Candidates []Hypothesis         `json:"candidates,omitempty"`
	PreMetrics MetricSnapshot       `json:"preMetrics"`
	PostMetrics MetricSnapshot      `json:"postMetrics,omitempty"`
	Remediation *RemediationRecord  `json:"remediation,omitempty"`
	Timeline   []TimelineEntry      `json:"timeline"`
	Postmortem string               `json:"postmortem,omitempty"`
	DetectedAt time.Time            `json:"detectedAt"`
	ResolvedAt *time.Time           `json:"resolvedAt,omitempty"`
	MTTRSeconds float64             `json:"mttrSeconds,omitempty"`
}

// AuditEvent is an immutable structured record of every decision Sentinel makes.
type AuditEvent struct {
	ID         string        `json:"id"`
	Timestamp  time.Time     `json:"timestamp"`
	Type       string        `json:"type"` // incident, rca, guardrail, action, verify, revert, circuit, approval, inject
	IncidentID string        `json:"incidentId,omitempty"`
	Namespace  string        `json:"namespace,omitempty"`
	Workload   string        `json:"workload,omitempty"`
	Message    string        `json:"message"`
	Outcome    string        `json:"outcome"` // ok, blocked, warn, fail
}
