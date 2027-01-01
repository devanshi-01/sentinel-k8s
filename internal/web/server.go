package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
	"github.com/k8s-sentinel/sentinel/internal/guardrails"
	"github.com/k8s-sentinel/sentinel/internal/k8s"
	"github.com/k8s-sentinel/sentinel/internal/metrics"
	"github.com/k8s-sentinel/sentinel/internal/operator"
	"github.com/k8s-sentinel/sentinel/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// Server serves the REST API, SSE stream, Prometheus /metrics, health probes, and embedded UI.
type Server struct {
	backend    k8s.ClusterBackend
	store      *store.Store
	controller *operator.Controller
	guards     *guardrails.Engine
	metrics    *metrics.Registry
	logger     *slog.Logger
	mux        *http.ServeMux
}

func NewServer(
	backend k8s.ClusterBackend,
	st *store.Store,
	ctrl *operator.Controller,
	guards *guardrails.Engine,
	reg *metrics.Registry,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		backend:    backend,
		store:      st,
		controller: ctrl,
		guards:     guards,
		metrics:    reg,
		logger:     logger,
		mux:        http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "mode": s.backend.Mode()})
	})
	s.mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(s.metrics.Render()))
	})

	s.mux.HandleFunc("GET /api/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/incidents", s.handleListIncidents)
	s.mux.HandleFunc("GET /api/incidents/{id}", s.handleGetIncident)
	s.mux.HandleFunc("GET /api/incidents/{id}/postmortem", s.handleGetPostmortem)
	s.mux.HandleFunc("POST /api/incidents/{id}/approve", s.handleApprove)
	s.mux.HandleFunc("POST /api/incidents/{id}/reject", s.handleReject)
	s.mux.HandleFunc("GET /api/policy", s.handleGetPolicy)
	s.mux.HandleFunc("PUT /api/policy", s.handleUpdatePolicy)
	s.mux.HandleFunc("POST /api/circuit-breaker/reset", s.handleResetBreaker)
	s.mux.HandleFunc("GET /api/audit", s.handleListAudit)
	s.mux.HandleFunc("GET /api/stream", s.handleSSE)

	// Chaos simulator controls (available only in simulate mode).
	s.mux.HandleFunc("POST /api/simulate/inject", s.handleInject)
	s.mux.HandleFunc("POST /api/simulate/heal", s.handleHeal)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		s.mux.Handle("/", http.FileServer(http.FS(sub)))
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":      s.backend.Mode(),
		"snapshot":  s.store.GetSnapshot(),
		"policy":    s.store.GetPolicy(),
		"stats":     s.store.Stats(),
		"incidents": s.store.ListIncidents(),
		"audit":     s.store.ListAudit(60),
	})
}

func (s *Server) handleListIncidents(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListIncidents())
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, ok := s.store.GetIncident(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "incident not found"})
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleGetPostmortem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, ok := s.store.GetIncident(id)
	if !ok {
		http.Error(w, "incident not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(inc.Postmortem))
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, err := s.controller.ApproveIncident(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inc, err := s.controller.RejectIncident(id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetPolicy())
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var patch struct {
		DryRun                 *bool             `json:"dryRun"`
		MinConfidence          *float64          `json:"minConfidence"`
		CooldownSeconds        *int              `json:"cooldownSeconds"`
		MaxActionsPerHour      *int              `json:"maxActionsPerHour"`
		MaxBlastRadiusReplicas *int              `json:"maxBlastRadiusReplicas"`
		RequireApprovalFor     *[]api.ActionType `json:"requireApprovalFor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated := s.store.UpdatePolicy(func(p *api.RemediationPolicy) {
		if patch.DryRun != nil {
			p.Spec.DryRun = *patch.DryRun
		}
		if patch.MinConfidence != nil && *patch.MinConfidence >= 0 && *patch.MinConfidence <= 1 {
			p.Spec.MinConfidence = *patch.MinConfidence
		}
		if patch.CooldownSeconds != nil && *patch.CooldownSeconds >= 0 {
			p.Spec.CooldownSeconds = *patch.CooldownSeconds
		}
		if patch.MaxActionsPerHour != nil && *patch.MaxActionsPerHour > 0 {
			p.Spec.MaxActionsPerHour = *patch.MaxActionsPerHour
		}
		if patch.MaxBlastRadiusReplicas != nil && *patch.MaxBlastRadiusReplicas > 0 {
			p.Spec.MaxBlastRadiusReplicas = *patch.MaxBlastRadiusReplicas
		}
		if patch.RequireApprovalFor != nil {
			p.Spec.RequireApprovalFor = *patch.RequireApprovalFor
		}
	})
	s.store.AppendAudit(api.AuditEvent{
		Type:    "policy",
		Message: fmt.Sprintf("Policy updated (dryRun=%v, minConf=%.0f%%, cooldown=%ds, approvalActions=%d)", updated.Spec.DryRun, updated.Spec.MinConfidence*100, updated.Spec.CooldownSeconds, len(updated.Spec.RequireApprovalFor)),
		Outcome: "ok",
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleResetBreaker(w http.ResponseWriter, _ *http.Request) {
	s.guards.ResetCircuitBreaker()
	s.metrics.SetCircuitBreaker(false)
	updated := s.store.UpdatePolicy(func(p *api.RemediationPolicy) {
		p.Status = s.guards.Status(time.Now().UTC())
	})
	s.store.AppendAudit(api.AuditEvent{
		Type:    "circuit",
		Message: "Circuit breaker manually reset to CLOSED",
		Outcome: "ok",
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListAudit(100))
}

func (s *Server) handleInject(w http.ResponseWriter, r *http.Request) {
	inj, ok := s.backend.(k8s.FaultInjector)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "chaos injection is only enabled in simulate mode"})
		return
	}
	var req struct {
		Namespace string            `json:"namespace"`
		Workload  string            `json:"workload"`
		Scenario  k8s.FaultScenario `json:"scenario"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Namespace == "" && strings.Contains(req.Workload, "/") {
		parts := strings.SplitN(req.Workload, "/", 2)
		req.Namespace, req.Workload = parts[0], parts[1]
	}
	if err := inj.InjectFault(req.Namespace, req.Workload, req.Scenario); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.store.AppendAudit(api.AuditEvent{
		Type:      "inject",
		Namespace: req.Namespace,
		Workload:  req.Workload,
		Message:   fmt.Sprintf("Injected chaos scenario %q on %s/%s", req.Scenario, req.Namespace, req.Workload),
		Outcome:   "warn",
	})
	// Trigger immediate reconciliation so UI responds without waiting for next tick.
	go func() {
		_ = s.controller.ReconcileOnce(context.Background())
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "injected", "scenario": string(req.Scenario)})
}

func (s *Server) handleHeal(w http.ResponseWriter, _ *http.Request) {
	inj, ok := s.backend.(k8s.FaultInjector)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "only available in simulate mode"})
		return
	}
	inj.HealAll()
	go func() { _ = s.controller.ReconcileOnce(context.Background()) }()
	s.store.AppendAudit(api.AuditEvent{Type: "action", Message: "Manual simulator reset: all workloads healed", Outcome: "ok"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "healed"})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	subID, ch := s.store.Subscribe()
	defer s.store.Unsubscribe(subID)

	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Kind, b)
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
