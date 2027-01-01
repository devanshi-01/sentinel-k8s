<div align="center">

# Sentinel (`sentinel-k8s`)

**An autonomous Kubernetes self-healing operator that understands *why* a service failed before trying to fix it.**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-sentinel--k8s.onrender.com-22c55e?style=flat-square&logo=render&logoColor=white)](https://sentinel-k8s.onrender.com)
[![Go](https://img.shields.io/badge/Built%20With-Go-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Kubernetes](https://img.shields.io/badge/Platform-Kubernetes-326CE5?style=flat-square&logo=kubernetes&logoColor=white)](https://kubernetes.io/)

[**Open Live Demo**](https://sentinel-k8s.onrender.com)

</div>

---

## Overview

Most alerting tools only tell you *that* something broke. Simple auto-healers blindly restart pods and risk making outages worse.

**Sentinel** works like an on-call SRE—it correlates live signals, identifies the likely root cause, applies strict safety checks, takes corrective action, verifies recovery, and documents the incident automatically.

---

## Key Features

- **Smart Root-Cause Analysis** — Correlates rollouts, metrics, pod health, events, logs, and node conditions to diagnose common failures (`bad rollouts`, `OOMKills`, `image pull errors`, `CrashLoopBackOff`, `traffic spikes`, and `node degradation`) with a confidence score.
- **Built-In Safety Guardrails** — Protects critical namespaces, enforces confidence thresholds, caps blast radius, applies cooldowns and action limits, and supports dry-run and human-approval modes.
- **Self-Verifying Remediation** — Checks service health after every fix and **automatically reverts its own change** if SLOs don't recover.
- **Circuit Breaker Protection** — Automatically pauses autonomous actions after repeated failed recoveries to prevent cascading outages.
- **Real-Time SRE Dashboard** — Live web interface with cluster health, incident stream, evidence inspector, safety controls, and built-in chaos simulation.
- **Automated Documentation & Observability** — Generates structured Markdown postmortems, keeps an audit trail, and exposes Prometheus-compatible metrics.
- **Lightweight & Dependency-Free** — Built with the Go standard library into a minimal, hardened non-root container image.

---

## Benefits

- **Faster Incident Recovery (Lower MTTR)** — Cuts detection-to-recovery time from minutes of manual debugging to seconds.
- **Fewer Blind Restarts & Alert Storms** — Deduplicates noisy incidents and acts on correlated evidence instead of guesswork.
- **Safer Automation** — Teams keep full control through policy guardrails, dry-run testing, approval gates, and automatic rollback-of-rollback.
- **Less On-Call Toil** — Automates repetitive triage and postmortem drafting so engineers can focus on root engineering fixes.
- **Easy to Demo Anywhere** — Includes a built-in simulation mode so anyone can explore failure scenarios safely without needing a Kubernetes cluster.

---

## Try It

Explore the live interactive dashboard here:  
**[https://sentinel-k8s.onrender.com](https://sentinel-k8s.onrender.com)**

*(Hosted on Render's free tier—if idle, the first load may take ~20–30 seconds to wake up.)*

---

<div align="center">
Built with Go · Kubernetes · Zero External Dependencies
</div>
