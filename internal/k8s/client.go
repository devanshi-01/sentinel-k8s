package k8s

import (
	"context"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

// FaultScenario names built-in chaos scenarios supported by the simulator backend.
type FaultScenario string

const (
	FaultBadRollout       FaultScenario = "bad-rollout"
	FaultOOMLeak          FaultScenario = "oom-leak"
	FaultCrashLoopConfig  FaultScenario = "crash-loop"
	FaultImagePull        FaultScenario = "image-pull"
	FaultTrafficSpike     FaultScenario = "traffic-spike"
	FaultNodeNotReady     FaultScenario = "node-not-ready"
	FaultDeceptiveRollout FaultScenario = "deceptive-rollout" // Triggers rollback-of-rollback verification test
)

// PodState summarizes a Kubernetes pod relevant to root-cause correlation.
type PodState struct {
	Name              string    `json:"name"`
	Namespace         string    `json:"namespace"`
	NodeName          string    `json:"nodeName"`
	Phase             string    `json:"phase"`
	Ready             bool      `json:"ready"`
	Restarts          int32     `json:"restarts"`
	WaitingReason     string    `json:"waitingReason,omitempty"`     // CrashLoopBackOff, ImagePullBackOff, ErrImagePull
	TerminationReason string    `json:"terminationReason,omitempty"` // OOMKilled, Error
	ExitCode          int32     `json:"exitCode,omitempty"`
	RecentLogs        []string  `json:"recentLogs,omitempty"`
	StartedAt         time.Time `json:"startedAt,omitempty"`
}

// K8sEvent represents a Kubernetes Warning/Normal event correlated with a workload or node.
type K8sEvent struct {
	Namespace      string    `json:"namespace"`
	InvolvedKind   string    `json:"involvedKind"`
	InvolvedName   string    `json:"involvedName"`
	Type           string    `json:"type"` // Normal, Warning
	Reason         string    `json:"reason"`
	Message        string    `json:"message"`
	Count          int32     `json:"count"`
	LastTimestamp  time.Time `json:"lastTimestamp"`
}

// NodeState represents cluster node health and schedulability.
type NodeState struct {
	Name          string    `json:"name"`
	Ready         bool      `json:"ready"`
	Unschedulable bool      `json:"unschedulable"`
	DiskPressure  bool      `json:"diskPressure"`
	MemoryPressure bool     `json:"memoryPressure"`
	CPUUtilPct    float64   `json:"cpuUtilPct"`
	MemUtilPct    float64   `json:"memUtilPct"`
	LastHeartbeat time.Time `json:"lastHeartbeat"`
}

// WorkloadState represents a Deployment (plus its pods, revision history, events, and live metrics).
type WorkloadState struct {
	Namespace       string             `json:"namespace"`
	Name            string             `json:"name"`
	Kind            string             `json:"kind"`
	Image           string             `json:"image"`
	PreviousImage   string             `json:"previousImage,omitempty"`
	Revision        int64              `json:"revision"`
	PreviousRevision int64             `json:"previousRevision,omitempty"`
	LastRolloutAt   time.Time          `json:"lastRolloutAt"`
	DesiredReplicas int32              `json:"desiredReplicas"`
	ReadyReplicas   int32              `json:"readyReplicas"`
	MemoryLimitMB   int64              `json:"memoryLimitMB"`
	Pods            []PodState         `json:"pods"`
	Events          []K8sEvent         `json:"events"`
	Metrics         api.MetricSnapshot `json:"metrics"`
	BaselineRPS     float64            `json:"baselineRPS"`
	ActiveFault     FaultScenario      `json:"activeFault,omitempty"`
}

// ClusterSnapshot captures the entire cluster state evaluated on a reconciliation tick.
type ClusterSnapshot struct {
	Timestamp time.Time       `json:"timestamp"`
	Mode      string          `json:"mode"`
	Workloads []WorkloadState `json:"workloads"`
	Nodes     []NodeState     `json:"nodes"`
	Policies  []api.RemediationPolicy `json:"policies"`
}

// ClusterBackend abstracts real Kubernetes API calls and the built-in simulator.
type ClusterBackend interface {
	Mode() string
	Snapshot(ctx context.Context, namespace string) (ClusterSnapshot, error)
	GetWorkload(ctx context.Context, namespace, name string) (WorkloadState, error)

	// Remediation mutations (each returns the pre-mutation snapshot for revert safety).
	RollbackDeployment(ctx context.Context, namespace, name string) (api.ActionSnapshot, error)
	ScaleDeployment(ctx context.Context, namespace, name string, replicas int32) (api.ActionSnapshot, error)
	UpdateMemoryLimit(ctx context.Context, namespace, name string, memoryMB int64) (api.ActionSnapshot, error)
	RestartDeployment(ctx context.Context, namespace, name string) (api.ActionSnapshot, error)
	CordonNode(ctx context.Context, nodeName string) (api.ActionSnapshot, error)
	RevertSnapshot(ctx context.Context, namespace, name string, snap api.ActionSnapshot) error

	// Persistence of IncidentReport CRDs in real clusters (no-op or memory in simulate mode).
	RecordIncidentReport(ctx context.Context, report api.IncidentReport) error
}

// FaultInjector is optionally implemented by the simulator backend for live chaos demos.
type FaultInjector interface {
	InjectFault(namespace, workload string, scenario FaultScenario) error
	TickSimulation()
	AutoInjectNext() (namespace, workload string, scenario FaultScenario, injected bool)
	HealAll()
}
