package k8s

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"sync"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

type simWorkload struct {
	state            WorkloadState
	remediationTicks int
	deceptive        bool
	savedImage       string
	savedRev         int64
}

// Simulator is a realistic multi-service Kubernetes fault simulator implementing ClusterBackend and FaultInjector.
type Simulator struct {
	mu           sync.RWMutex
	rng          *rand.Rand
	workloads    map[string]*simWorkload
	nodes        map[string]*NodeState
	policy       api.RemediationPolicy
	reports      []api.IncidentReport
	autoIdx      int
	autoCycle    []struct{ ns, name string; fault FaultScenario }
	lastAutoTime time.Time
}

func NewSimulator(defaultPolicy api.RemediationPolicy) *Simulator {
	now := time.Now().UTC()
	s := &Simulator{
		rng:       rand.New(rand.NewSource(time.Now().UnixNano())),
		workloads: make(map[string]*simWorkload),
		nodes:     make(map[string]*NodeState),
		policy:    defaultPolicy,
		lastAutoTime: now.Add(-25 * time.Second), // Trigger first demo incident quickly
		autoCycle: []struct{ ns, name string; fault FaultScenario }{
			{ns: "payments", name: "payments-api", fault: FaultBadRollout},
			{ns: "checkout", name: "cart-service", fault: FaultOOMLeak},
			{ns: "catalog", name: "inventory-api", fault: FaultTrafficSpike},
			{ns: "auth", name: "token-service", fault: FaultImagePull},
			{ns: "search", name: "search-indexer", fault: FaultCrashLoopConfig},
			{ns: "payments", name: "ledger-worker", fault: FaultDeceptiveRollout},
		},
	}

	for i := 1; i <= 4; i++ {
		name := fmt.Sprintf("worker-%d", i)
		s.nodes[name] = &NodeState{
			Name:          name,
			Ready:         true,
			Unschedulable: false,
			CPUUtilPct:    24 + float64(i*4),
			MemUtilPct:    40 + float64(i*5),
			LastHeartbeat: now,
		}
	}

	seed := []struct {
		ns, name, image string
		replicas        int32
		memMB           int64
		rps             float64
		node            string
	}{
		{"payments", "payments-api", "ghcr.io/acme/payments-api:v2.4.1", 4, 512, 420, "worker-1"},
		{"payments", "ledger-worker", "ghcr.io/acme/ledger-worker:v1.9.0", 3, 512, 180, "worker-2"},
		{"checkout", "cart-service", "ghcr.io/acme/cart-service:v3.1.0", 3, 384, 310, "worker-2"},
		{"auth", "token-service", "ghcr.io/acme/token-service:v4.0.2", 4, 256, 650, "worker-3"},
		{"catalog", "inventory-api", "ghcr.io/acme/inventory-api:v1.5.4", 2, 512, 240, "worker-3"},
		{"search", "search-indexer", "ghcr.io/acme/search-indexer:v2.2.0", 3, 768, 150, "worker-4"},
		{"kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.11.3", 2, 170, 900, "worker-1"},
	}

	for _, sd := range seed {
		pods := make([]PodState, 0, sd.replicas)
		for i := 0; i < int(sd.replicas); i++ {
			pods = append(pods, PodState{
				Name:       fmt.Sprintf("%s-%s-%d", sd.name, shortHash(sd.name), i+1),
				Namespace:  sd.ns,
				NodeName:   sd.node,
				Phase:      "Running",
				Ready:      true,
				StartedAt:  now.Add(-2 * time.Hour),
				RecentLogs: []string{fmt.Sprintf("INFO server listening on :8080 rev=12 image=%s", sd.image)},
			})
		}
		key := sd.ns + "/" + sd.name
		s.workloads[key] = &simWorkload{
			state: WorkloadState{
				Namespace:        sd.ns,
				Name:             sd.name,
				Kind:             "Deployment",
				Image:            sd.image,
				PreviousImage:    bumpTagDown(sd.image),
				Revision:         12,
				PreviousRevision: 11,
				LastRolloutAt:    now.Add(-3 * time.Hour),
				DesiredReplicas:  sd.replicas,
				ReadyReplicas:    sd.replicas,
				MemoryLimitMB:    sd.memMB,
				Pods:             pods,
				BaselineRPS:      sd.rps,
				Metrics: api.MetricSnapshot{
					ErrorRatePct:    0.15,
					P99LatencyMs:    68,
					CPUUtilPct:      28,
					MemoryUtilPct:   44,
					RequestRPS:      sd.rps,
					ReadyReplicas:   sd.replicas,
					DesiredReplicas: sd.replicas,
					Timestamp:       now,
				},
			},
		}
	}

	return s
}

func (s *Simulator) Mode() string { return "simulate" }

func (s *Simulator) Snapshot(_ context.Context, namespace string) (ClusterSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now().UTC()
	workloads := make([]WorkloadState, 0, len(s.workloads))
	for _, sw := range s.workloads {
		if namespace != "" && sw.state.Namespace != namespace {
			continue
		}
		workloads = append(workloads, cloneWorkload(sw.state))
	}
	nodes := make([]NodeState, 0, len(s.nodes))
	for _, n := range s.nodes {
		nodes = append(nodes, *n)
	}
	return ClusterSnapshot{
		Timestamp: now,
		Mode:      "simulate",
		Workloads: workloads,
		Nodes:     nodes,
		Policies:  []api.RemediationPolicy{s.policy},
	}, nil
}

func (s *Simulator) GetWorkload(_ context.Context, namespace, name string) (WorkloadState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return WorkloadState{}, fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	return cloneWorkload(sw.state), nil
}

func (s *Simulator) RollbackDeployment(_ context.Context, namespace, name string) (api.ActionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return api.ActionSnapshot{}, fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	snap := api.ActionSnapshot{
		PreviousImage:    sw.state.Image,
		PreviousRevision: sw.state.Revision,
		PreviousReplicas: sw.state.DesiredReplicas,
		PreviousMemoryMB: sw.state.MemoryLimitMB,
	}
	if sw.state.PreviousImage != "" {
		sw.state.Image, sw.state.PreviousImage = sw.state.PreviousImage, sw.state.Image
		sw.state.Revision, sw.state.PreviousRevision = sw.state.PreviousRevision, sw.state.Revision
	}
	// Unless this is a deceptive fault (external DB outage), rolling back heals the workload.
	if !sw.deceptive {
		s.healWorkloadLocked(sw)
	} else {
		sw.state.Events = append(sw.state.Events, K8sEvent{
			Namespace:     namespace,
			InvolvedKind:  "Deployment",
			InvolvedName:  name,
			Type:          "Warning",
			Reason:        "RollbackNoEffect",
			Message:       "SLO still breaching after rollback; upstream dependency fault suspected",
			Count:         1,
			LastTimestamp: time.Now().UTC(),
		})
	}
	return snap, nil
}

func (s *Simulator) ScaleDeployment(_ context.Context, namespace, name string, replicas int32) (api.ActionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return api.ActionSnapshot{}, fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	snap := api.ActionSnapshot{
		PreviousReplicas: sw.state.DesiredReplicas,
		PreviousImage:    sw.state.Image,
		PreviousRevision: sw.state.Revision,
		PreviousMemoryMB: sw.state.MemoryLimitMB,
	}
	sw.state.DesiredReplicas = replicas
	sw.state.ReadyReplicas = replicas
	now := time.Now().UTC()
	for len(sw.state.Pods) < int(replicas) {
		idx := len(sw.state.Pods) + 1
		sw.state.Pods = append(sw.state.Pods, PodState{
			Name:      fmt.Sprintf("%s-%s-%d", sw.state.Name, shortHash(sw.state.Name), idx),
			Namespace: namespace,
			NodeName:  "worker-3",
			Phase:     "Running",
			Ready:     true,
			StartedAt: now,
		})
	}
	if !sw.deceptive {
		sw.state.ActiveFault = ""
		sw.state.Metrics.CPUUtilPct = 42
		sw.state.Metrics.P99LatencyMs = 88
		sw.state.Metrics.ErrorRatePct = 0.25
		sw.state.Metrics.ReadyReplicas = replicas
		sw.state.Metrics.DesiredReplicas = replicas
		sw.state.Metrics.Timestamp = now
	}
	return snap, nil
}

func (s *Simulator) UpdateMemoryLimit(_ context.Context, namespace, name string, memoryMB int64) (api.ActionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return api.ActionSnapshot{}, fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	snap := api.ActionSnapshot{
		PreviousMemoryMB: sw.state.MemoryLimitMB,
		PreviousImage:    sw.state.Image,
		PreviousRevision: sw.state.Revision,
		PreviousReplicas: sw.state.DesiredReplicas,
	}
	sw.state.MemoryLimitMB = memoryMB
	if !sw.deceptive {
		s.healWorkloadLocked(sw)
	}
	return snap, nil
}

func (s *Simulator) RestartDeployment(_ context.Context, namespace, name string) (api.ActionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return api.ActionSnapshot{}, fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	snap := api.ActionSnapshot{
		PreviousImage:    sw.state.Image,
		PreviousRevision: sw.state.Revision,
		PreviousReplicas: sw.state.DesiredReplicas,
		PreviousMemoryMB: sw.state.MemoryLimitMB,
	}
	if !sw.deceptive {
		s.healWorkloadLocked(sw)
	}
	return snap, nil
}

func (s *Simulator) CordonNode(_ context.Context, nodeName string) (api.ActionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.nodes[nodeName]
	if !ok {
		return api.ActionSnapshot{}, fmt.Errorf("node %s not found", nodeName)
	}
	node.Unschedulable = true
	now := time.Now().UTC()
	// Reschedule impacted pods onto healthy worker-1.
	for _, sw := range s.workloads {
		moved := false
		for i := range sw.state.Pods {
			if sw.state.Pods[i].NodeName == nodeName {
				sw.state.Pods[i].NodeName = "worker-1"
				sw.state.Pods[i].Ready = true
				sw.state.Pods[i].Phase = "Running"
				moved = true
			}
		}
		if moved && !sw.deceptive {
			s.healWorkloadLocked(sw)
		}
	}
	node.LastHeartbeat = now
	return api.ActionSnapshot{NodeName: nodeName}, nil
}

func (s *Simulator) RevertSnapshot(_ context.Context, namespace, name string, snap api.ActionSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.NodeName != "" {
		if node, ok := s.nodes[snap.NodeName]; ok {
			node.Unschedulable = false
		}
	}
	sw, ok := s.workloads[namespace+"/"+name]
	if !ok {
		return fmt.Errorf("workload %s/%s not found", namespace, name)
	}
	if snap.PreviousImage != "" {
		sw.state.Image = snap.PreviousImage
	}
	if snap.PreviousRevision > 0 {
		sw.state.Revision = snap.PreviousRevision
	}
	if snap.PreviousReplicas > 0 {
		sw.state.DesiredReplicas = snap.PreviousReplicas
		if len(sw.state.Pods) > int(snap.PreviousReplicas) {
			sw.state.Pods = sw.state.Pods[:snap.PreviousReplicas]
		}
	}
	if snap.PreviousMemoryMB > 0 {
		sw.state.MemoryLimitMB = snap.PreviousMemoryMB
	}
	// Clear deceptive fault after alert/revert so cluster stabilizes on subsequent cycles.
	sw.deceptive = false
	sw.state.Events = append(sw.state.Events, K8sEvent{
		Namespace:     namespace,
		InvolvedKind:  "Deployment",
		InvolvedName:  name,
		Type:          "Warning",
		Reason:        "SentinelReverted",
		Message:       "Reverted autonomous mutation because post-remediation SLO verification failed",
		Count:         1,
		LastTimestamp: time.Now().UTC(),
	})
	return nil
}

func (s *Simulator) RecordIncidentReport(_ context.Context, report api.IncidentReport) error {
	s.mu.Lock()
	s.reports = append(s.reports, report)
	s.mu.Unlock()
	return nil
}

// InjectFault triggers a realistic production failure scenario on a simulated workload.
func (s *Simulator) InjectFault(namespace, workload string, scenario FaultScenario) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sw, ok := s.workloads[namespace+"/"+workload]
	if !ok {
		return fmt.Errorf("workload %s/%s not found", namespace, workload)
	}
	now := time.Now().UTC()
	sw.state.ActiveFault = scenario
	sw.deceptive = false
	sw.state.Events = nil

	switch scenario {
	case FaultBadRollout:
		sw.savedImage = sw.state.Image
		sw.savedRev = sw.state.Revision
		sw.state.PreviousImage = sw.state.Image
		sw.state.PreviousRevision = sw.state.Revision
		sw.state.Revision++
		sw.state.Image = bumpTagUp(sw.state.Image)
		sw.state.LastRolloutAt = now.Add(-45 * time.Second)
		sw.state.Metrics.ErrorRatePct = 18.4 + s.rng.Float64()*8
		sw.state.Metrics.P99LatencyMs = 890 + s.rng.Float64()*240
		sw.state.Metrics.CPUUtilPct = 62
		sw.state.Metrics.Timestamp = now
		sw.state.Pods[0].RecentLogs = []string{
			fmt.Sprintf("ERROR handler panic: nil pointer dereference in checkout/v2 (%s)", sw.state.Image),
			"ERROR HTTP 500 POST /v1/charge duration=912ms regression detected",
		}
		sw.state.Events = []K8sEvent{{
			Namespace: namespace, InvolvedKind: "Deployment", InvolvedName: workload,
			Type: "Normal", Reason: "ScalingReplicaSet", Message: fmt.Sprintf("Rolled out revision %d (%s)", sw.state.Revision, sw.state.Image),
			Count: 1, LastTimestamp: now.Add(-45 * time.Second),
		}}

	case FaultOOMLeak:
		sw.state.Metrics.MemoryUtilPct = 97.4
		sw.state.Metrics.ErrorRatePct = 9.2
		sw.state.Metrics.P99LatencyMs = 640
		sw.state.ReadyReplicas = max32(1, sw.state.DesiredReplicas-2)
		sw.state.Metrics.ReadyReplicas = sw.state.ReadyReplicas
		sw.state.Metrics.Timestamp = now
		for i := 0; i < len(sw.state.Pods) && i < 2; i++ {
			sw.state.Pods[i].Ready = false
			sw.state.Pods[i].TerminationReason = "OOMKilled"
			sw.state.Pods[i].ExitCode = 137
			sw.state.Pods[i].Restarts += 4
			sw.state.Pods[i].RecentLogs = []string{
				"WARN runtime: GC forced pause 410ms heap=368MB/384MB",
				"FATAL out of memory: container exceeded cgroup memory limit",
			}
		}
		sw.state.Events = []K8sEvent{{
			Namespace: namespace, InvolvedKind: "Pod", InvolvedName: sw.state.Pods[0].Name,
			Type: "Warning", Reason: "OOMKilling", Message: fmt.Sprintf("Memory cgroup out of memory: killed process in %s", workload),
			Count: 4, LastTimestamp: now,
		}}

	case FaultCrashLoopConfig:
		sw.state.ReadyReplicas = 1
		sw.state.Metrics.ReadyReplicas = 1
		sw.state.Metrics.ErrorRatePct = 22.1
		sw.state.Metrics.P99LatencyMs = 520
		sw.state.Metrics.Timestamp = now
		for i := 0; i < len(sw.state.Pods) && i < 2; i++ {
			sw.state.Pods[i].Ready = false
			sw.state.Pods[i].WaitingReason = "CrashLoopBackOff"
			sw.state.Pods[i].Restarts += 6
			sw.state.Pods[i].RecentLogs = []string{
				"FATAL invalid config: missing env ELASTIC_DSN (connection refused)",
				"panic: failed to initialize indexer pipeline",
			}
		}
		sw.state.Events = []K8sEvent{{
			Namespace: namespace, InvolvedKind: "Pod", InvolvedName: sw.state.Pods[0].Name,
			Type: "Warning", Reason: "BackOff", Message: "Back-off restarting failed container",
			Count: 9, LastTimestamp: now,
		}}

	case FaultImagePull:
		sw.state.PreviousImage = sw.state.Image
		sw.state.PreviousRevision = sw.state.Revision
		sw.state.Revision++
		sw.state.Image = bumpTagBroken(sw.state.Image)
		sw.state.LastRolloutAt = now.Add(-30 * time.Second)
		sw.state.ReadyReplicas = max32(0, sw.state.DesiredReplicas-2)
		sw.state.Metrics.ReadyReplicas = sw.state.ReadyReplicas
		sw.state.Metrics.ErrorRatePct = 34.0
		sw.state.Metrics.Timestamp = now
		sw.state.Pods[0].Ready = false
		sw.state.Pods[0].WaitingReason = "ImagePullBackOff"
		sw.state.Events = []K8sEvent{{
			Namespace: namespace, InvolvedKind: "Pod", InvolvedName: sw.state.Pods[0].Name,
			Type: "Warning", Reason: "Failed", Message: fmt.Sprintf("Failed to pull image %q: manifest unknown", sw.state.Image),
			Count: 3, LastTimestamp: now,
		}}

	case FaultTrafficSpike:
		sw.state.Metrics.RequestRPS = sw.state.BaselineRPS * 3.4
		sw.state.Metrics.CPUUtilPct = 94.8
		sw.state.Metrics.P99LatencyMs = 740
		sw.state.Metrics.ErrorRatePct = 5.4
		sw.state.Metrics.Timestamp = now
		sw.state.Pods[0].RecentLogs = []string{
			fmt.Sprintf("WARN worker pool saturated queue_depth=412 rps=%.0f", sw.state.Metrics.RequestRPS),
		}

	case FaultNodeNotReady:
		nodeName := sw.state.Pods[0].NodeName
		if n, ok := s.nodes[nodeName]; ok {
			n.Ready = false
			n.DiskPressure = true
			n.Unschedulable = false
			n.CPUUtilPct = 96
			n.MemUtilPct = 91
			n.LastHeartbeat = now.Add(-75 * time.Second)
		}
		sw.state.ReadyReplicas = max32(0, sw.state.DesiredReplicas-1)
		sw.state.Metrics.ReadyReplicas = sw.state.ReadyReplicas
		sw.state.Metrics.ErrorRatePct = 11.5
		sw.state.Metrics.P99LatencyMs = 680
		sw.state.Pods[0].Ready = false

	case FaultDeceptiveRollout:
		sw.deceptive = true
		sw.state.PreviousImage = sw.state.Image
		sw.state.PreviousRevision = sw.state.Revision
		sw.state.Revision++
		sw.state.Image = bumpTagUp(sw.state.Image)
		sw.state.LastRolloutAt = now.Add(-20 * time.Second)
		sw.state.Metrics.ErrorRatePct = 19.6
		sw.state.Metrics.P99LatencyMs = 940
		sw.state.Metrics.Timestamp = now
		sw.state.Pods[0].RecentLogs = []string{
			"ERROR HTTP 500 ledger commit timeout after 900ms (external DB read-replica stalled)",
		}
	}

	return nil
}

// TickSimulation adds small organic telemetry jitter so live charts look alive.
func (s *Simulator) TickSimulation() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, sw := range s.workloads {
		m := &sw.state.Metrics
		m.Timestamp = now
		if sw.state.ActiveFault == "" {
			m.ErrorRatePct = clamp(0.15+s.rng.Float64()*0.35, 0.05, 1.0)
			m.P99LatencyMs = clamp(65+s.rng.Float64()*40, 40, 140)
			m.CPUUtilPct = clamp(25+s.rng.Float64()*18, 12, 55)
			m.MemoryUtilPct = clamp(42+s.rng.Float64()*12, 25, 68)
			m.RequestRPS = math.Round(sw.state.BaselineRPS * (0.9 + s.rng.Float64()*0.2))
			m.ReadyReplicas = sw.state.DesiredReplicas
			m.DesiredReplicas = sw.state.DesiredReplicas
		} else {
			m.ErrorRatePct = clamp(m.ErrorRatePct+(s.rng.Float64()-0.5)*1.4, 0, 100)
			m.P99LatencyMs = clamp(m.P99LatencyMs+(s.rng.Float64()-0.5)*35, 40, 3000)
		}
	}
	for _, n := range s.nodes {
		if n.Ready {
			n.CPUUtilPct = clamp(n.CPUUtilPct+(s.rng.Float64()-0.5)*3, 12, 65)
			n.LastHeartbeat = now
		}
	}
}

// AutoInjectNext periodically triggers one of the curated demo faults when auto-inject is enabled.
func (s *Simulator) AutoInjectNext() (string, string, FaultScenario, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastAutoTime) < 35*time.Second {
		return "", "", "", false
	}
	// Don't stack too many simultaneous faults.
	activeCount := 0
	for _, sw := range s.workloads {
		if sw.state.ActiveFault != "" {
			activeCount++
		}
	}
	if activeCount >= 1 {
		return "", "", "", false
	}
	next := s.autoCycle[s.autoIdx%len(s.autoCycle)]
	s.autoIdx++
	s.lastAutoTime = time.Now().UTC()
	s.mu.Unlock()
	err := s.InjectFault(next.ns, next.name, next.fault)
	s.mu.Lock()
	if err != nil {
		return "", "", "", false
	}
	return next.ns, next.name, next.fault, true
}

func (s *Simulator) HealAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sw := range s.workloads {
		s.healWorkloadLocked(sw)
	}
	for _, n := range s.nodes {
		n.Ready = true
		n.DiskPressure = false
		n.MemoryPressure = false
		n.Unschedulable = false
		n.CPUUtilPct = 28
		n.MemUtilPct = 44
		n.LastHeartbeat = time.Now().UTC()
	}
}

func (s *Simulator) healWorkloadLocked(sw *simWorkload) {
	now := time.Now().UTC()
	sw.state.ActiveFault = ""
	sw.deceptive = false
	sw.state.ReadyReplicas = sw.state.DesiredReplicas
	sw.state.Metrics = api.MetricSnapshot{
		ErrorRatePct:    0.18,
		P99LatencyMs:    72,
		CPUUtilPct:      30,
		MemoryUtilPct:   46,
		RequestRPS:      sw.state.BaselineRPS,
		ReadyReplicas:   sw.state.DesiredReplicas,
		DesiredReplicas: sw.state.DesiredReplicas,
		Timestamp:       now,
	}
	for i := range sw.state.Pods {
		sw.state.Pods[i].Ready = true
		sw.state.Pods[i].Phase = "Running"
		sw.state.Pods[i].WaitingReason = ""
		sw.state.Pods[i].TerminationReason = ""
		sw.state.Pods[i].ExitCode = 0
		sw.state.Pods[i].RecentLogs = []string{
			fmt.Sprintf("INFO healthy serving image=%s rev=%d", sw.state.Image, sw.state.Revision),
		}
	}
}

func cloneWorkload(in WorkloadState) WorkloadState {
	cp := in
	cp.Pods = make([]PodState, len(in.Pods))
	for i, p := range in.Pods {
		cp.Pods[i] = p
		if p.RecentLogs != nil {
			cp.Pods[i].RecentLogs = append([]string(nil), p.RecentLogs...)
		}
	}
	if in.Events != nil {
		cp.Events = append([]K8sEvent(nil), in.Events...)
	}
	return cp
}

func bumpTagUp(image string) string {
	return image + "-canary"
}

func bumpTagDown(image string) string {
	return image + ".prev"
}

func bumpTagBroken(image string) string {
	return image + "-missing-sha"
}

func shortHash(name string) string {
	if len(name) >= 5 {
		return name[:5]
	}
	return name
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func max32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}
