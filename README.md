# Sentinel — Autonomous Kubernetes Root-Cause & Remediation Operator

**Sentinel** (`sentinel.devops.io/v1alpha1`) is a production-grade, zero-dependency Go Kubernetes Operator that detects SLO breaches in real time, correlates multi-signal telemetry to identify the root cause, enforces strict safety guardrails, executes autonomous remediations, **verifies post-action SLO recovery**, automatically **reverts its own changes** if recovery fails, and generates structured Markdown incident postmortems.

## Architecture

```text
  Kubernetes API / Telemetry (or Built-in Fault Simulator)
                           │
                           ▼
        ┌─────────────────────────────────────┐
        │   Reconciliation Controller Loop    │
        └──────────────────┬──────────────────┘
                           ▼
        ┌─────────────────────────────────────┐
        │  Weighted Causal RCA Engine         │  ◄── Rollouts, Pods, Logs,
        │  (6 Failure Classes + Confidence)   │      Events, Metrics, Nodes
        └──────────────────┬──────────────────┘
                           ▼
        ┌─────────────────────────────────────┐
        │  Safety Guardrails & Circuit Breaker│  ◄── Protected NS, Allow-list,
        │  (DryRun / Approval / Cooldown /    │      Confidence, Blast Radius,
        │   Sliding-Hour Budget)              │      Consecutive Failure Trip
        └──────────────────┬──────────────────┘
                           ▼
        ┌─────────────────────────────────────┐
        │  Action Executor (with Pre-Snapshot)│
        └──────────────────┬──────────────────┘
                           ▼
        ┌─────────────────────────────────────┐
        │  SLO Verification Loop              │
        │   • Healthy  → Resolved + MTTR      │
        │   • Breached → Auto-Revert Snapshot │
        └──────────────────┬──────────────────┘
                           ▼
   IncidentReport CRD · Markdown Postmortem · /metrics · Webhook · SSE Dashboard
```

## Key Capabilities

- **Zero external Go dependencies** — pure Go 1.24 stdlib with a minimal static `scratch` container image (`USER 65532`).
- **Multi-Signal Root-Cause Analysis (`internal/engine/rca.go`)**:
  - `bad-rollout` → `rollback-deployment`
  - `oom-kill` → `bump-memory-limit` (or `rollback-deployment` when correlated with a recent leak rollout)
  - `image-pull-error` → `rollback-deployment`
  - `crash-loop-config` → `rolling-restart` (or `rollback-deployment` on recent rollout)
  - `traffic-saturation` → `scale-up-deployment`
  - `node-degradation` → `cordon-and-drain-node`
- **Production Safety Guardrails (`internal/guardrails/guardrails.go`)**:
  - Protected namespace deny-list (`kube-system`, `kube-public`, `sentinel-system`)
  - Explicit target namespace & allowed-action policies
  - Minimum confidence gate (`minConfidence`)
  - Blast-radius replica cap (`maxBlastRadiusReplicas`)
  - Per-workload cooldown & global sliding-hour action budget
  - Dry-run observation mode & human-in-the-loop approval gates (`AwaitingApproval`)
  - Circuit breaker that trips **OPEN** after repeated verification failures
- **Automatic Rollback-of-Rollback**: Every mutation captures a pre-action `ActionSnapshot`. If post-remediation SLO probes fail, Sentinel automatically reverts its own change and marks the incident `Reverted`.
- **Two Operating Modes**:
  - `--mode=simulate`: Built-in 7-workload, 4-node fault simulator with 7 injectable chaos scenarios (including `deceptive-rollout` to test rollback-of-rollback!) and a live dark-mode SRE Command Center dashboard.
  - `--mode=kube`: Real Kubernetes operator using in-cluster ServiceAccount auth (`KUBERNETES_SERVICE_HOST` + CA/token) or `KUBE_API_SERVER` via `kubectl proxy`.
- **Observability & Audit**:
  - Real-time SSE web dashboard (`/`)
  - Prometheus exposition metrics (`/metrics`): incidents, remediations, guardrail blocks, circuit breaker state, MTTR histogram
  - Immutable structured audit trail (`/api/audit`)
  - Auto-generated Markdown postmortems (`/api/incidents/{id}/postmortem`)

## Quick Start (Local Simulator Mode)

```bash
go run ./cmd/sentinel --mode=simulate --addr=:8080
```

Then open `http://localhost:8080` (or scrape `http://localhost:8080/metrics`).

### Try the Chaos Scenarios via API

```bash
# Inject a bad rollout on payments/payments-api (auto-heals via rollback)
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"payments","workload":"payments-api","scenario":"bad-rollout"}'

# Inject a deceptive rollout (triggers automatic rollback-of-rollback!)
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"payments","workload":"ledger-worker","scenario":"deceptive-rollout"}'

# Attempt fault on protected kube-system namespace (blocked by guardrail!)
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"kube-system","workload":"coredns","scenario":"bad-rollout"}'
```

## Deploy to a Real Kubernetes Cluster (`kind` / `minikube` / EKS / GKE)

```bash
make docker-build
make deploy
kubectl -n sentinel-system port-forward svc/sentinel-dashboard 8080:8080
```

Test with sample broken apps:

```bash
kubectl apply -f config/samples/demo-crashloop.yaml
kubectl apply -f config/samples/demo-oom.yaml
kubectl get incidentreports -A
```

## Tests

```bash
make vet
make test
```
