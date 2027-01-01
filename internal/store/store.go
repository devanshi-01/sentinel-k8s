package store

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
)

// StreamEvent is broadcast to connected SSE dashboard clients.
type StreamEvent struct {
	Kind      string    `json:"kind"` // incident, audit, snapshot, policy
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

// Store maintains incidents, immutable audit logs, latest cluster snapshot, policy state, and SSE subscribers.
type Store struct {
	mu             sync.RWMutex
	incidents      map[string]*api.IncidentReport
	incidentOrder  []string
	audit          []api.AuditEvent
	maxAudit       int
	policy         api.RemediationPolicy
	latestSnapshot k8s.ClusterSnapshot
	subs           map[int]chan StreamEvent
	nextSubID      int
	seq            atomic.Uint64
}

func New(policy api.RemediationPolicy, maxAudit int) *Store {
	if maxAudit <= 0 {
		maxAudit = 500
	}
	return &Store{
		incidents: make(map[string]*api.IncidentReport),
		audit:     make([]api.AuditEvent, 0, maxAudit),
		maxAudit:  maxAudit,
		policy:    policy,
		subs:      make(map[int]chan StreamEvent),
	}
}

func (s *Store) NextIncidentID() string {
	n := s.seq.Add(1)
	return fmt.Sprintf("INC-%s-%03d", time.Now().UTC().Format("0102"), n)
}

func (s *Store) NextAuditID() string {
	n := s.seq.Add(1)
	return fmt.Sprintf("AUD-%06d", n)
}

func (s *Store) Subscribe() (int, <-chan StreamEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextSubID
	s.nextSubID++
	ch := make(chan StreamEvent, 64)
	s.subs[id] = ch
	return id, ch
}

func (s *Store) Unsubscribe(id int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ch, ok := s.subs[id]; ok {
		close(ch)
		delete(s.subs, id)
	}
}

func (s *Store) publishLocked(ev StreamEvent) {
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
			// Drop if client is slow to keep operator non-blocking.
		}
	}
}

func (s *Store) SetSnapshot(snap k8s.ClusterSnapshot) {
	s.mu.Lock()
	s.latestSnapshot = snap
	s.publishLocked(StreamEvent{Kind: "snapshot", Timestamp: snap.Timestamp, Payload: snap})
	s.mu.Unlock()
}

func (s *Store) GetSnapshot() k8s.ClusterSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.latestSnapshot
}

func (s *Store) GetPolicy() api.RemediationPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

func (s *Store) UpdatePolicy(fn func(*api.RemediationPolicy)) api.RemediationPolicy {
	s.mu.Lock()
	fn(&s.policy)
	cp := s.policy
	s.publishLocked(StreamEvent{Kind: "policy", Timestamp: time.Now().UTC(), Payload: cp})
	s.mu.Unlock()
	return cp
}

func (s *Store) SaveIncident(inc api.IncidentReport) {
	s.mu.Lock()
	cp := cloneIncident(inc)
	if _, exists := s.incidents[inc.ID]; !exists {
		s.incidentOrder = append(s.incidentOrder, inc.ID)
	}
	s.incidents[inc.ID] = &cp
	s.publishLocked(StreamEvent{Kind: "incident", Timestamp: time.Now().UTC(), Payload: cp})
	s.mu.Unlock()
}

func (s *Store) GetIncident(id string) (api.IncidentReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inc, ok := s.incidents[id]
	if !ok {
		return api.IncidentReport{}, false
	}
	return cloneIncident(*inc), true
}

func (s *Store) ListIncidents() []api.IncidentReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]api.IncidentReport, 0, len(s.incidentOrder))
	for i := len(s.incidentOrder) - 1; i >= 0; i-- {
		if inc, ok := s.incidents[s.incidentOrder[i]]; ok {
			out = append(out, cloneIncident(*inc))
		}
	}
	return out
}

func (s *Store) ActiveIncidentFor(namespace, workload string) (api.IncidentReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.incidentOrder) - 1; i >= 0; i-- {
		inc := s.incidents[s.incidentOrder[i]]
		if inc == nil {
			continue
		}
		if inc.Namespace == namespace && inc.Workload == workload {
			switch inc.Phase {
			case api.PhaseDetected, api.PhaseAnalyzing, api.PhaseAwaitingApprove, api.PhaseRemediating, api.PhaseVerifying:
				return cloneIncident(*inc), true
			}
		}
	}
	return api.IncidentReport{}, false
}

// RecentIncidentFor prevents noisy duplicate incidents while a Suppressed, DryRun,
// or Reverted fault remains unresolved within the deduplication window.
func (s *Store) RecentIncidentFor(namespace, workload string, category api.RootCauseCategory, window time.Duration, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.incidentOrder) - 1; i >= 0; i-- {
		inc := s.incidents[s.incidentOrder[i]]
		if inc == nil {
			continue
		}
		if inc.Namespace != namespace || inc.Workload != workload || inc.RootCause.Category != category {
			continue
		}
		switch inc.Phase {
		case api.PhaseSuppressed, api.PhaseDryRun, api.PhaseRolledBack:
			if now.Sub(inc.DetectedAt) < window {
				return true
			}
		}
	}
	return false
}

func (s *Store) AppendAudit(ev api.AuditEvent) {
	if ev.ID == "" {
		ev.ID = s.NextAuditID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	s.mu.Lock()
	if len(s.audit) >= s.maxAudit {
		copy(s.audit, s.audit[1:])
		s.audit[len(s.audit)-1] = ev
	} else {
		s.audit = append(s.audit, ev)
	}
	s.publishLocked(StreamEvent{Kind: "audit", Timestamp: ev.Timestamp, Payload: ev})
	s.mu.Unlock()
}

func (s *Store) ListAudit(limit int) []api.AuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.audit) {
		limit = len(s.audit)
	}
	out := make([]api.AuditEvent, 0, limit)
	for i := len(s.audit) - 1; i >= len(s.audit)-limit; i-- {
		out = append(out, s.audit[i])
	}
	return out
}

// Stats returns quick operational KPIs for the dashboard header.
func (s *Store) Stats() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var active, resolved, reverted, awaiting, dryRun, suppressed int
	var mttrSum float64
	var mttrCount int
	byCategory := map[string]int{}

	for _, inc := range s.incidents {
		byCategory[string(inc.RootCause.Category)]++
		switch inc.Phase {
		case api.PhaseResolved:
			resolved++
			if inc.MTTRSeconds > 0 {
				mttrSum += inc.MTTRSeconds
				mttrCount++
			}
		case api.PhaseRolledBack:
			reverted++
		case api.PhaseAwaitingApprove:
			awaiting++
		case api.PhaseDryRun:
			dryRun++
		case api.PhaseSuppressed:
			suppressed++
		case api.PhaseFailed:
			// counted separately in total
		default:
			active++
		}
	}

	avgMTTR := 0.0
	if mttrCount > 0 {
		avgMTTR = mttrSum / float64(mttrCount)
	}

	// Stable category breakdown slice
	type catEntry struct {
		Category string `json:"category"`
		Count    int    `json:"count"`
	}
	cats := make([]catEntry, 0, len(byCategory))
	for k, v := range byCategory {
		cats = append(cats, catEntry{Category: k, Count: v})
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].Count > cats[j].Count })

	return map[string]any{
		"totalIncidents": len(s.incidents),
		"active":         active,
		"awaiting":       awaiting,
		"resolved":       resolved,
		"reverted":       reverted,
		"dryRun":         dryRun,
		"suppressed":     suppressed,
		"avgMTTRSeconds": avgMTTR,
		"byCategory":     cats,
	}
}

func cloneIncident(in api.IncidentReport) api.IncidentReport {
	cp := in
	if in.Timeline != nil {
		cp.Timeline = append([]api.TimelineEntry(nil), in.Timeline...)
	}
	if in.Candidates != nil {
		cp.Candidates = append([]api.Hypothesis(nil), in.Candidates...)
	}
	if in.Remediation != nil {
		rem := *in.Remediation
		if in.Remediation.GuardrailNotes != nil {
			rem.GuardrailNotes = append([]string(nil), in.Remediation.GuardrailNotes...)
		}
		cp.Remediation = &rem
	}
	if in.ResolvedAt != nil {
		t := *in.ResolvedAt
		cp.ResolvedAt = &t
	}
	return cp
}
