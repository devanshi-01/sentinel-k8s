<div align="center">

# Sentinel (`sentinel-k8s`)

**Autonomous Kubernetes Root-Cause Analysis & Guarded Self-Healing Operator**

[![Go Version](https://img.shields.io/badge/Go-1.24-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Kubernetes CRD](https://img.shields.io/badge/Kubernetes-sentinel.devops.io%2Fv1alpha1-326CE5?style=flat-square&logo=kubernetes&logoColor=white)](https://kubernetes.io/)
[![Dependencies](https://img.shields.io/badge/External%20Deps-0%20(stdlib)-22c55e?style=flat-square)](#architecture)
[![Container](https://img.shields.io/badge/Image-scratch%20%7C%20non--root-0ea5e9?style=flat-square&logo=docker&logoColor=white)](./Dockerfile)

Detect SLO breaches in real time, correlate multi-signal telemetry to identify the root cause, enforce strict safety guardrails, execute autonomous remediations, **verify post-action SLO recovery**, **automatically revert failed fixes**, and generate Markdown postmortems — all in a single zero-dependency Go binary.

[Quick Start](#quick-start) · [Architecture](#architecture) · [Root-Cause Engine](#root-cause-analysis-engine) · [Safety Guardrails](#safety-guardrails) · [Deploy to Kubernetes](#deploy-to-kubernetes) · [API Reference](#api-reference)

</div>

---

## Why Sentinel?

Most cluster alerting tools tell you *that* something is broken. Simple auto-healers blindly restart pods and risk causing cascading outages.

**Sentinel** closes the loop like an experienced SRE:

1. **Correlates instead of guessing** — ranks competing hypotheses across recent rollouts, pod termination codes, container logs, Kubernetes events, SLO metrics, and node pressure.
2. **Never mutates blindly** — gates every action behind protected namespaces, confidence thresholds, blast-radius limits, cooldowns, hourly action budgets, dry-run mode, human approval queues, and a circuit breaker.
3. **Verifies recovery (rollback-of-rollback)** — snapshots workload state before every mutation, probes SLO health afterward, and automatically reverts its own change if metrics fail to recover.
4. **Leaves an audit trail** — emits immutable structured audit logs, Prometheus `/metrics`, webhook alerts, `IncidentReport` CRDs, and Markdown incident postmortems.

---

## Architecture

```mermaid
flowchart TD
    A["Kubernetes API / Telemetry<br/>(or Built-in Fault Simulator)"] --> B["Reconciliation Controller<br/>(Serialized Loop + Deduplication)"]
    B --> C["Weighted Causal RCA Engine<br/>(6 Failure Classes + Confidence Score)"]
    C --> D["Safety Guardrails & Circuit Breaker<br/>(Protected NS · Confidence · Cooldown · Budget · Blast Radius)"]
    D -->|Denied| E["Suppressed Incident<br/>+ Audit Log + Metric"]
    D -->|Dry-Run| F["Observation Report<br/>(No Cluster Mutation)"]
    D -->|Needs Approval| G["AwaitingApproval Queue<br/>(Approve / Reject via API or UI)"]
    D -->|Allowed| H["Action Executor<br/>(Captures Pre-Action Snapshot)"]
    G -->|Approved| H
    H --> I["Post-Remediation SLO Verification Loop"]
    I -->|SLO Restored| J["Resolved · MTTR Recorded<br/>Circuit Breaker Reset"]
    I -->|Still Breached| K["Auto-Revert Snapshot<br/>(Rollback-of-Rollback)"]
    J --> L["IncidentReport CRD · Markdown Postmortem<br/>Prometheus /metrics · Webhook · SSE Dashboard"]
    K --> L
```

### Design Highlights

- **Zero external Go dependencies** — built purely on the Go 1.24 standard library (Kubernetes REST client with in-cluster ServiceAccount TLS/CA auth, Prometheus exposition exporter, embedded HTML/JS/CSS dashboard via `go:embed`).
- **Tiny hardened container** — multi-stage static `scratch` image running as non-root UID `65532` with `readOnlyRootFilesystem: true` and all Linux capabilities dropped.
- **Race-safe reconciliation** — mutex-serialized operator cycles with ongoing-incident deduplication to prevent alert storms.
- **Two operating modes**:
  - `--mode=simulate`: built-in 7-workload, 4-node Kubernetes fault simulator with 7 injectable chaos scenarios and a live dark-mode SRE Command Center dashboard.
  - `--mode=kube`: real Kubernetes operator consuming Deployments, Pods, Nodes, Events, and custom `RemediationPolicy` / `IncidentReport` CRDs.

---

## Root-Cause Analysis Engine

The RCA engine (`internal/engine/rca.go`) scores evidence across metrics, pods, logs, Kubernetes events, rollout recency, and node conditions, then normalizes competing hypotheses into calibrated confidence scores (`0%–99%`).

| Category | Key Signals Correlated | Default Remediation |
| :--- | :--- | :--- |
| `bad-rollout` | Error/P99 spike shortly after a new Deployment revision, panic/5xx logs | `rollback-deployment` |
| `oom-kill` | `OOMKilled` / exit code `137`, memory saturation `>= 90%`, heap/OOM logs | `bump-memory-limit` *(or `rollback-deployment` on leak rollout)* |
| `image-pull-error` | `ImagePullBackOff` / `ErrImagePull`, recent image change, pull failure events | `rollback-deployment` |
| `crash-loop-config` | `CrashLoopBackOff`, high restart count, fatal/missing-env logs, `BackOff` events | `rolling-restart` *(or `rollback-deployment` on recent rollout)* |
| `traffic-saturation` | RPS surge `>= 1.6x` baseline, high CPU utilization, queueing P99 latency | `scale-up-deployment` |
| `node-degradation` | Node `Ready=false`, `DiskPressure`, or `MemoryPressure` hosting impacted pods | `cordon-and-drain-node` |

---

## Safety Guardrails

Every proposed mutation is evaluated in strict fail-safe order (`internal/guardrails/guardrails.go`):

1. **Protected namespaces** — never mutates `kube-system`, `kube-public`, `kube-node-lease`, or `sentinel-system`.
2. **Target namespace allow-list** — optional restriction to specific namespaces.
3. **Action allow-list** — restricts permitted autonomous verbs.
4. **Circuit breaker** — automatically trips **OPEN** after repeated failed SLO verifications and halts all mutations until cooldown expires or manually reset.
5. **Minimum RCA confidence** — blocks low-confidence guesses below `minConfidence`.
6. **Blast-radius cap** — blocks autonomous mutations on workloads exceeding `maxBlastRadiusReplicas`.
7. **Per-workload cooldown** — prevents rapid flapping on the same Deployment.
8. **Sliding-hour action budget** — caps cluster-wide mutations per hour (`maxActionsPerHour`).
9. **Dry-run mode** — runs full detection, RCA, and postmortem generation without mutating workloads.
10. **Human-in-the-loop approval** — pauses actions listed in `requireApprovalFor` in `AwaitingApproval` until approved or rejected via the UI or REST API.

---

## Quick Start

### Option 1: Run Locally with Go 1.24+

```bash
git clone https://github.com/devanshi-01/sentinel-k8s.git
cd sentinel-k8s
go run ./cmd/sentinel --mode=simulate --addr=:8080
```

Open:
- **Live SRE Dashboard:** `http://localhost:8080`
- **Prometheus Metrics:** `http://localhost:8080/metrics`
- **Health Probes:** `http://localhost:8080/healthz` · `http://localhost:8080/readyz`

> On Ubuntu, if `snap install go` asks for classic confinement, run `sudo snap install go --classic`.

### Option 2: Run with Docker

```bash
git clone https://github.com/devanshi-01/sentinel-k8s.git
cd sentinel-k8s
docker build -t sentinel-k8s .
docker run --rm -p 8080:8080 sentinel-k8s --mode=simulate --addr=:8080
```

### Build Static Binary

```bash
make build   # outputs bin/sentinel
```

---

## Interactive Chaos Demo Scenarios

Use the **Chaos Fault Injector** bar in the dashboard or trigger scenarios directly via `curl`:

```bash
# 1. Bad rollout -> detected as bad-rollout, auto-rolled back, verified Resolved
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"payments","workload":"payments-api","scenario":"bad-rollout"}'

# 2. Deceptive rollout -> rollback does NOT fix SLO, automatically Reverted (rollback-of-rollback)
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"payments","workload":"ledger-worker","scenario":"deceptive-rollout"}'

# 3. Protected namespace -> blocked by guardrail and marked Suppressed
curl -X POST http://localhost:8080/api/simulate/inject \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"kube-system","workload":"coredns","scenario":"bad-rollout"}'
```

All supported scenarios: `bad-rollout`, `oom-leak`, `crash-loop`, `image-pull`, `traffic-spike`, `node-not-ready`, `deceptive-rollout`.

---

## Deploy to Kubernetes

Tested manifest layout for `kind`, `minikube`, EKS, GKE, or AKS:

```bash
# Build image (for kind, load it directly into the cluster)
make docker-build
kind load docker-image ghcr.io/k8s-sentinel/sentinel:v0.1.0

# Install CRDs, least-privilege RBAC, Deployment, Service, and default policy
make deploy

# Access the dashboard
kubectl -n sentinel-system port-forward svc/sentinel-dashboard 8080:8080
```

Test with the included intentionally broken sample workloads:

```bash
kubectl apply -f config/samples/demo-crashloop.yaml
kubectl apply -f config/samples/demo-oom.yaml
kubectl get remediationpolicies,incidentreports -A
```

---

## Configuration

Every option works as either a CLI flag or environment variable:

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--mode` | `SENTINEL_MODE` | `simulate` | Operating mode: `simulate` or `kube` |
| `--addr` | `SENTINEL_LISTEN_ADDR` | `:8080` | HTTP address for dashboard, REST API, and `/metrics` |
| `--namespace` | `SENTINEL_NAMESPACE` | `""` *(all)* | Namespace scope to watch |
| `--reconcile-interval` | `SENTINEL_RECONCILE_INTERVAL` | `3s` | Reconciliation loop cadence |
| `--verify-window` | `SENTINEL_VERIFY_WINDOW` | `2s` | Wait between post-remediation SLO probes |
| `--verify-attempts` | `SENTINEL_VERIFY_ATTEMPTS` | `4` | Probes before marking resolved or reverting |
| `--dry-run` | `SENTINEL_DRY_RUN` | `false` | Observe and run RCA without mutating workloads |
| `--auto-inject` | `SENTINEL_AUTO_INJECT` | `true` | Periodically inject demo faults in `simulate` mode |
| `--kubeconfig` | `KUBECONFIG` | `""` | Path to kubeconfig (or use `KUBE_API_SERVER` with `kubectl proxy`) |
| `--webhook-url` | `SENTINEL_WEBHOOK_URL` | `""` | Optional Slack, Discord, or generic webhook URL |
| — | `SENTINEL_MAX_AUDIT_EVENTS` | `500` | In-memory immutable audit trail ring-buffer size |

---

## API Reference

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Embedded real-time SRE Command Center dashboard |
| `GET /healthz` · `GET /readyz` | Liveness and readiness probes |
| `GET /metrics` | Prometheus text exposition format metrics |
| `GET /api/overview` | Combined snapshot, stats, policy, incidents, and recent audit events |
| `GET /api/stream` | Server-Sent Events (SSE) live stream (`snapshot`, `incident`, `policy`, `audit`) |
| `GET /api/incidents` | List all detected incidents |
| `GET /api/incidents/{id}` | Detailed incident report including ranked hypotheses & evidence |
| `GET /api/incidents/{id}/postmortem` | Auto-generated Markdown postmortem report |
| `POST /api/incidents/{id}/approve` | Approve a paused `AwaitingApproval` remediation |
| `POST /api/incidents/{id}/reject` | Reject a paused remediation and suppress action |
| `GET /api/policy` · `PUT /api/policy` | Read or live-update guardrail settings |
| `POST /api/circuit-breaker/reset` | Manually close an open circuit breaker |
| `GET /api/audit` | Fetch immutable structured audit trail |
| `POST /api/simulate/inject` | Inject a chaos scenario *(simulate mode only)* |
| `POST /api/simulate/heal` | Reset all simulated workloads to healthy *(simulate mode only)* |

---

## Prometheus Metrics

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `sentinel_reconcile_total` | Counter | — | Total operator reconciliation cycles executed |
| `sentinel_reconcile_errors_total` | Counter | — | Total reconciliation errors |
| `sentinel_active_incidents` | Gauge | — | Currently open incidents |
| `sentinel_circuit_breaker_open` | Gauge | — | `1` if circuit breaker is open, `0` otherwise |
| `sentinel_incidents_total` | Counter | `category`, `severity` | Incidents detected by root-cause class and severity |
| `sentinel_remediations_total` | Counter | `action`, `outcome` | Remediation attempts (`resolved`, `reverted`, `error`) |
| `sentinel_guardrail_blocks_total` | Counter | `action` | Actions blocked by safety guardrails |
| `sentinel_mttr_seconds` | Histogram | `le` | Mean time to recover from detection to verified SLO health |

---

## Project Structure

```text
sentinel-k8s/
├── cmd/sentinel/main.go             # Entrypoint, flags, signal handling
├── internal/
│   ├── api/types.go                 # CRD types, hypotheses, snapshots, audit events
│   ├── config/config.go             # Flag & environment configuration parser
│   ├── engine/
│   │   ├── rca.go                   # Multi-signal weighted causal RCA engine
│   │   ├── postmortem.go            # Automated Markdown postmortem generator
│   │   └── rca_test.go              # Unit tests for all 6 failure classes + postmortems
│   ├── guardrails/
│   │   ├── guardrails.go            # Fail-safe policy engine & circuit breaker
│   │   └── guardrails_test.go       # Guardrail & breaker tests
│   ├── k8s/
│   │   ├── client.go                # ClusterBackend & FaultInjector interfaces
│   │   ├── kube_client.go           # Zero-dependency Kubernetes REST API client
│   │   └── simulator.go             # 7-workload, 4-node fault simulator
│   ├── metrics/prometheus.go        # Lock-free Prometheus text exporter
│   ├── notify/webhook.go            # Non-blocking webhook alert dispatcher
│   ├── operator/
│   │   ├── controller.go            # Reconciliation loop, verification & auto-revert
│   │   └── controller_test.go       # End-to-end integration tests
│   ├── store/store.go               # Thread-safe store, deduplication & SSE bus
│   └── web/
│       ├── server.go                # REST API, SSE stream, /metrics, probes
│       └── static/index.html        # Embedded dark-mode SRE Command Center UI
├── config/
│   ├── crd/                         # OpenAPI v3 CRDs (RemediationPolicy, IncidentReport)
│   ├── rbac/rbac.yaml               # Least-privilege ServiceAccount & ClusterRole
│   ├── manager/deployment.yaml      # Hardened operator Deployment & Service
│   └── samples/                     # Default policy + CrashLoop & OOM demo apps
├── Dockerfile                       # Multi-stage static scratch image (non-root)
└── Makefile                         # build, run, vet, test, docker-build, deploy
```

---

## Testing

```bash
make vet
make test    # runs go test -race -v ./...
```

---

## Roadmap

- [ ] ReplicaSet revision template copy for full rollback parity in `kube` mode
- [ ] Live Prometheus PromQL adapter for real cluster error-rate & P99 ingestion
- [ ] Native kubeconfig YAML & client-cert loader (beyond in-cluster SA & `kubectl proxy`)
- [ ] Helm chart packaging and GitOps-compatible PR rollback suggestions
- [ ] Optional LLM-assisted natural-language postmortem enrichment

---

<div align="center">
Built with Go 1.24 · Kubernetes CRDs · Zero External Dependencies
</div>
