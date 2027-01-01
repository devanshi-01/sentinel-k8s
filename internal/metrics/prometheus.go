package metrics

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Registry is a lightweight, dependency-free Prometheus text-format exporter.
type Registry struct {
	mu                 sync.RWMutex
	incidentsTotal     map[string]uint64 // key: category|severity
	remediationsTotal  map[string]uint64 // key: action|outcome
	guardrailBlocks    map[string]uint64 // key: action
	reconcileTotal     uint64
	reconcileErrors    uint64
	activeIncidents    float64
	circuitBreakerOpen float64
	mttrSum            float64
	mttrCount          uint64
	mttrBuckets        []float64
	mttrBucketCounts   []uint64
}

func New() *Registry {
	buckets := []float64{5, 10, 20, 30, 60, 120, 300}
	return &Registry{
		incidentsTotal:    make(map[string]uint64),
		remediationsTotal: make(map[string]uint64),
		guardrailBlocks:   make(map[string]uint64),
		mttrBuckets:       buckets,
		mttrBucketCounts:  make([]uint64, len(buckets)),
	}
}

func (r *Registry) IncReconcile(err bool) {
	r.mu.Lock()
	r.reconcileTotal++
	if err {
		r.reconcileErrors++
	}
	r.mu.Unlock()
}

func (r *Registry) IncIncident(category, severity string) {
	key := category + "|" + severity
	r.mu.Lock()
	r.incidentsTotal[key]++
	r.mu.Unlock()
}

func (r *Registry) IncRemediation(action, outcome string) {
	key := action + "|" + outcome
	r.mu.Lock()
	r.remediationsTotal[key]++
	r.mu.Unlock()
}

func (r *Registry) IncGuardrailBlock(action string) {
	r.mu.Lock()
	r.guardrailBlocks[action]++
	r.mu.Unlock()
}

func (r *Registry) ObserveMTTR(seconds float64) {
	r.mu.Lock()
	r.mttrSum += seconds
	r.mttrCount++
	for i, bound := range r.mttrBuckets {
		if seconds <= bound {
			r.mttrBucketCounts[i]++
		}
	}
	r.mu.Unlock()
}

func (r *Registry) SetActiveIncidents(n int) {
	r.mu.Lock()
	r.activeIncidents = float64(n)
	r.mu.Unlock()
}

func (r *Registry) SetCircuitBreaker(open bool) {
	r.mu.Lock()
	if open {
		r.circuitBreakerOpen = 1
	} else {
		r.circuitBreakerOpen = 0
	}
	r.mu.Unlock()
}

// Render emits Prometheus exposition format 0.0.4.
func (r *Registry) Render() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var b strings.Builder
	b.WriteString("# HELP sentinel_reconcile_total Total operator reconciliation loops executed.\n")
	b.WriteString("# TYPE sentinel_reconcile_total counter\n")
	fmt.Fprintf(&b, "sentinel_reconcile_total %d\n", r.reconcileTotal)

	b.WriteString("# HELP sentinel_reconcile_errors_total Total operator reconciliation loop errors.\n")
	b.WriteString("# TYPE sentinel_reconcile_errors_total counter\n")
	fmt.Fprintf(&b, "sentinel_reconcile_errors_total %d\n", r.reconcileErrors)

	b.WriteString("# HELP sentinel_active_incidents Current number of open incidents.\n")
	b.WriteString("# TYPE sentinel_active_incidents gauge\n")
	fmt.Fprintf(&b, "sentinel_active_incidents %.0f\n", r.activeIncidents)

	b.WriteString("# HELP sentinel_circuit_breaker_open Whether the remediation circuit breaker is open (1=open).\n")
	b.WriteString("# TYPE sentinel_circuit_breaker_open gauge\n")
	fmt.Fprintf(&b, "sentinel_circuit_breaker_open %.0f\n", r.circuitBreakerOpen)

	b.WriteString("# HELP sentinel_incidents_total Total incidents detected by category and severity.\n")
	b.WriteString("# TYPE sentinel_incidents_total counter\n")
	for _, k := range sortedKeys(r.incidentsTotal) {
		parts := strings.SplitN(k, "|", 2)
		fmt.Fprintf(&b, "sentinel_incidents_total{category=%q,severity=%q} %d\n", parts[0], parts[1], r.incidentsTotal[k])
	}

	b.WriteString("# HELP sentinel_remediations_total Total autonomous remediation attempts by action and outcome.\n")
	b.WriteString("# TYPE sentinel_remediations_total counter\n")
	for _, k := range sortedKeys(r.remediationsTotal) {
		parts := strings.SplitN(k, "|", 2)
		fmt.Fprintf(&b, "sentinel_remediations_total{action=%q,outcome=%q} %d\n", parts[0], parts[1], r.remediationsTotal[k])
	}

	b.WriteString("# HELP sentinel_guardrail_blocks_total Total remediation actions blocked by safety guardrails.\n")
	b.WriteString("# TYPE sentinel_guardrail_blocks_total counter\n")
	for _, k := range sortedKeys(r.guardrailBlocks) {
		fmt.Fprintf(&b, "sentinel_guardrail_blocks_total{action=%q} %d\n", k, r.guardrailBlocks[k])
	}

	b.WriteString("# HELP sentinel_mttr_seconds Mean time to recover from incident detection to SLO verification.\n")
	b.WriteString("# TYPE sentinel_mttr_seconds histogram\n")
	for i, bound := range r.mttrBuckets {
		fmt.Fprintf(&b, "sentinel_mttr_seconds_bucket{le=\"%.0f\"} %d\n", bound, r.mttrBucketCounts[i])
	}
	fmt.Fprintf(&b, "sentinel_mttr_seconds_bucket{le=\"+Inf\"} %d\n", r.mttrCount)
	fmt.Fprintf(&b, "sentinel_mttr_seconds_sum %.3f\n", r.mttrSum)
	fmt.Fprintf(&b, "sentinel_mttr_seconds_count %d\n", r.mttrCount)

	return b.String()
}

func sortedKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
