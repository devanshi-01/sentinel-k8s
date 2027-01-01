package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

const (
	inClusterTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// KubeClient is a zero-dependency Kubernetes REST API client supporting in-cluster
// ServiceAccount auth and direct kubeconfig API server URLs.
type KubeClient struct {
	baseURL string
	token   string
	client  *http.Client
}

// NewKubeClient initializes a Kubernetes API client from in-cluster env or kubeconfig path.
func NewKubeClient(kubeconfigPath string) (*KubeClient, error) {
	if host := os.Getenv("KUBERNETES_SERVICE_HOST"); host != "" {
		port := os.Getenv("KUBERNETES_SERVICE_PORT")
		if port == "" {
			port = "443"
		}
		tokenBytes, err := os.ReadFile(inClusterTokenPath)
		if err != nil {
			return nil, fmt.Errorf("read service account token: %w", err)
		}
		caBytes, err := os.ReadFile(inClusterCAPath)
		if err != nil {
			return nil, fmt.Errorf("read cluster CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caBytes)
		return &KubeClient{
			baseURL: fmt.Sprintf("https://%s:%s", host, port),
			token:   strings.TrimSpace(string(tokenBytes)),
			client: &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				},
			},
		}, nil
	}

	// Minimal direct-endpoint support via env vars for kubectl-proxy or local dev.
	if server := os.Getenv("KUBE_API_SERVER"); server != "" {
		return &KubeClient{
			baseURL: strings.TrimRight(server, "/"),
			token:   os.Getenv("KUBE_API_TOKEN"),
			client:  &http.Client{Timeout: 10 * time.Second},
		}, nil
	}

	if kubeconfigPath == "" {
		return nil, fmt.Errorf("not running in-cluster and neither KUBE_API_SERVER nor kubeconfig configured; use --mode=simulate for local demo")
	}
	return nil, fmt.Errorf("kubeconfig file %q provided: run inside Kubernetes with ServiceAccount RBAC or expose via 'kubectl proxy' and set KUBE_API_SERVER=http://127.0.0.1:8001", kubeconfigPath)
}

func (k *KubeClient) Mode() string { return "kube" }

func (k *KubeClient) do(ctx context.Context, method, path, contentType string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.baseURL+path, rdr)
	if err != nil {
		return err
	}
	if k.token != "" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("kube API %s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (k *KubeClient) Snapshot(ctx context.Context, namespace string) (ClusterSnapshot, error) {
	now := time.Now().UTC()
	depPath := "/apis/apps/v1/deployments"
	podPath := "/api/v1/pods"
	evtPath := "/api/v1/events"
	if namespace != "" {
		depPath = fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments", namespace)
		podPath = fmt.Sprintf("/api/v1/namespaces/%s/pods", namespace)
		evtPath = fmt.Sprintf("/api/v1/namespaces/%s/events", namespace)
	}

	var depList k8sDeploymentList
	if err := k.do(ctx, http.MethodGet, depPath, "", nil, &depList); err != nil {
		return ClusterSnapshot{}, err
	}
	var podList k8sPodList
	if err := k.do(ctx, http.MethodGet, podPath, "", nil, &podList); err != nil {
		return ClusterSnapshot{}, err
	}
	var evtList k8sEventList
	_ = k.do(ctx, http.MethodGet, evtPath, "", nil, &evtList)
	var nodeList k8sNodeList
	_ = k.do(ctx, http.MethodGet, "/api/v1/nodes", "", nil, &nodeList)

	nodes := make([]NodeState, 0, len(nodeList.Items))
	for _, n := range nodeList.Items {
		ns := NodeState{Name: n.Metadata.Name, Unschedulable: n.Spec.Unschedulable, LastHeartbeat: now}
		for _, c := range n.Status.Conditions {
			if c.Type == "Ready" {
				ns.Ready = c.Status == "True"
			}
			if c.Type == "DiskPressure" {
				ns.DiskPressure = c.Status == "True"
			}
			if c.Type == "MemoryPressure" {
				ns.MemoryPressure = c.Status == "True"
			}
		}
		nodes = append(nodes, ns)
	}

	workloads := make([]WorkloadState, 0, len(depList.Items))
	for _, d := range depList.Items {
		image := ""
		memMB := int64(256)
		if len(d.Spec.Template.Spec.Containers) > 0 {
			c := d.Spec.Template.Spec.Containers[0]
			image = c.Image
			memMB = parseMemoryMi(c.Resources.Limits["memory"])
		}
		rev, _ := strconv.ParseInt(d.Metadata.Annotations["deployment.kubernetes.io/revision"], 10, 64)
		w := WorkloadState{
			Namespace:       d.Metadata.Namespace,
			Name:            d.Metadata.Name,
			Kind:            "Deployment",
			Image:           image,
			Revision:        rev,
			DesiredReplicas: d.Spec.Replicas,
			ReadyReplicas:   d.Status.ReadyReplicas,
			MemoryLimitMB:   memMB,
			Metrics: api.MetricSnapshot{
				ReadyReplicas:   d.Status.ReadyReplicas,
				DesiredReplicas: d.Spec.Replicas,
				Timestamp:       now,
			},
		}
		for _, p := range podList.Items {
			if p.Metadata.Namespace != w.Namespace || !strings.HasPrefix(p.Metadata.Name, w.Name+"-") {
				continue
			}
			ps := PodState{
				Name:      p.Metadata.Name,
				Namespace: p.Metadata.Namespace,
				NodeName:  p.Spec.NodeName,
				Phase:     p.Status.Phase,
			}
			for _, cs := range p.Status.ContainerStatuses {
				ps.Ready = cs.Ready
				ps.Restarts += cs.RestartCount
				if cs.State.Waiting != nil {
					ps.WaitingReason = cs.State.Waiting.Reason
				}
				if cs.LastState.Terminated != nil {
					ps.TerminationReason = cs.LastState.Terminated.Reason
					ps.ExitCode = cs.LastState.Terminated.ExitCode
				}
			}
			w.Pods = append(w.Pods, ps)
		}
		for _, ev := range evtList.Items {
			if ev.InvolvedObject.Namespace == w.Namespace && strings.HasPrefix(ev.InvolvedObject.Name, w.Name) {
				w.Events = append(w.Events, K8sEvent{
					Namespace:     ev.InvolvedObject.Namespace,
					InvolvedKind:  ev.InvolvedObject.Kind,
					InvolvedName:  ev.InvolvedObject.Name,
					Type:          ev.Type,
					Reason:        ev.Reason,
					Message:       ev.Message,
					Count:         ev.Count,
					LastTimestamp: now,
				})
			}
		}
		workloads = append(workloads, w)
	}

	// Load custom RemediationPolicy CRDs if installed.
	var polList struct {
		Items []api.RemediationPolicy `json:"items"`
	}
	_ = k.do(ctx, http.MethodGet, fmt.Sprintf("/apis/%s/%s/remediationpolicies", api.Group, api.Version), "", nil, &polList)

	return ClusterSnapshot{
		Timestamp: now,
		Mode:      "kube",
		Workloads: workloads,
		Nodes:     nodes,
		Policies:  polList.Items,
	}, nil
}

func (k *KubeClient) GetWorkload(ctx context.Context, namespace, name string) (WorkloadState, error) {
	snap, err := k.Snapshot(ctx, namespace)
	if err != nil {
		return WorkloadState{}, err
	}
	for _, w := range snap.Workloads {
		if w.Name == name {
			return w, nil
		}
	}
	return WorkloadState{}, fmt.Errorf("deployment %s/%s not found", namespace, name)
}

func (k *KubeClient) RollbackDeployment(ctx context.Context, namespace, name string) (api.ActionSnapshot, error) {
	w, err := k.GetWorkload(ctx, namespace, name)
	if err != nil {
		return api.ActionSnapshot{}, err
	}
	snap := api.ActionSnapshot{PreviousImage: w.Image, PreviousRevision: w.Revision, PreviousReplicas: w.DesiredReplicas, PreviousMemoryMB: w.MemoryLimitMB}
	// Trigger rolling restart / restore annotation; in production pair with ReplicaSet revision template copy.
	return snap, k.RestartDeploymentOnly(ctx, namespace, name)
}

func (k *KubeClient) ScaleDeployment(ctx context.Context, namespace, name string, replicas int32) (api.ActionSnapshot, error) {
	w, err := k.GetWorkload(ctx, namespace, name)
	if err != nil {
		return api.ActionSnapshot{}, err
	}
	snap := api.ActionSnapshot{PreviousReplicas: w.DesiredReplicas}
	patch := map[string]any{"spec": map[string]any{"replicas": replicas}}
	err = k.do(ctx, http.MethodPatch, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", namespace, name), "application/merge-patch+json", patch, nil)
	return snap, err
}

func (k *KubeClient) UpdateMemoryLimit(ctx context.Context, namespace, name string, memoryMB int64) (api.ActionSnapshot, error) {
	w, err := k.GetWorkload(ctx, namespace, name)
	if err != nil {
		return api.ActionSnapshot{}, err
	}
	snap := api.ActionSnapshot{PreviousMemoryMB: w.MemoryLimitMB}
	patch := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"containers": []map[string]any{{
						"name":      name,
						"resources": map[string]any{"limits": map[string]string{"memory": fmt.Sprintf("%dMi", memoryMB)}},
					}},
				},
			},
		},
	}
	err = k.do(ctx, http.MethodPatch, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", namespace, name), "application/strategic-merge-patch+json", patch, nil)
	return snap, err
}

func (k *KubeClient) RestartDeployment(ctx context.Context, namespace, name string) (api.ActionSnapshot, error) {
	w, err := k.GetWorkload(ctx, namespace, name)
	if err != nil {
		return api.ActionSnapshot{}, err
	}
	return api.ActionSnapshot{PreviousRevision: w.Revision, PreviousImage: w.Image}, k.RestartDeploymentOnly(ctx, namespace, name)
}

func (k *KubeClient) RestartDeploymentOnly(ctx context.Context, namespace, name string) error {
	patch := map[string]any{
		"spec": map[string]any{
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{"sentinel.devops.io/restartedAt": time.Now().UTC().Format(time.RFC3339)},
				},
			},
		},
	}
	return k.do(ctx, http.MethodPatch, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s", namespace, name), "application/merge-patch+json", patch, nil)
}

func (k *KubeClient) CordonNode(ctx context.Context, nodeName string) (api.ActionSnapshot, error) {
	patch := map[string]any{"spec": map[string]any{"unschedulable": true}}
	err := k.do(ctx, http.MethodPatch, fmt.Sprintf("/api/v1/nodes/%s", nodeName), "application/merge-patch+json", patch, nil)
	return api.ActionSnapshot{NodeName: nodeName}, err
}

func (k *KubeClient) RevertSnapshot(ctx context.Context, namespace, name string, snap api.ActionSnapshot) error {
	if snap.NodeName != "" {
		patch := map[string]any{"spec": map[string]any{"unschedulable": false}}
		if err := k.do(ctx, http.MethodPatch, fmt.Sprintf("/api/v1/nodes/%s", snap.NodeName), "application/merge-patch+json", patch, nil); err != nil {
			return err
		}
	}
	if snap.PreviousReplicas > 0 {
		_, err := k.ScaleDeployment(ctx, namespace, name, snap.PreviousReplicas)
		return err
	}
	return nil
}

func (k *KubeClient) RecordIncidentReport(ctx context.Context, report api.IncidentReport) error {
	report.TypeMeta = api.TypeMeta{APIVersion: api.Group + "/" + api.Version, Kind: "IncidentReport"}
	report.ObjectMeta = api.ObjectMeta{Name: strings.ToLower(report.ID), Namespace: report.Namespace}
	path := fmt.Sprintf("/apis/%s/%s/namespaces/%s/incidentreports", api.Group, api.Version, report.Namespace)
	return k.do(ctx, http.MethodPost, path, "application/json", report, nil)
}

func parseMemoryMi(s string) int64 {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "Mi") {
		v, _ := strconv.ParseInt(strings.TrimSuffix(s, "Mi"), 10, 64)
		return v
	}
	if strings.HasSuffix(s, "Gi") {
		v, _ := strconv.ParseInt(strings.TrimSuffix(s, "Gi"), 10, 64)
		return v * 1024
	}
	return 256
}

// Minimal Kubernetes API JSON decoding structs.
type k8sDeploymentList struct {
	Items []struct {
		Metadata struct {
			Name        string            `json:"name"`
			Namespace   string            `json:"namespace"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			Replicas int32 `json:"replicas"`
			Template struct {
				Spec struct {
					Containers []struct {
						Image     string `json:"image"`
						Resources struct {
							Limits map[string]string `json:"limits"`
						} `json:"resources"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
		Status struct {
			ReadyReplicas int32 `json:"readyReplicas"`
		} `json:"status"`
	} `json:"items"`
}

type k8sPodList struct {
	Items []struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			NodeName string `json:"nodeName"`
		} `json:"spec"`
		Status struct {
			Phase             string `json:"phase"`
			ContainerStatuses []struct {
				Ready        bool  `json:"ready"`
				RestartCount int32 `json:"restartCount"`
				State        struct {
					Waiting *struct {
						Reason string `json:"reason"`
					} `json:"waiting"`
				} `json:"state"`
				LastState struct {
					Terminated *struct {
						Reason   string `json:"reason"`
						ExitCode int32  `json:"exitCode"`
					} `json:"terminated"`
				} `json:"lastState"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

type k8sEventList struct {
	Items []struct {
		InvolvedObject struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"involvedObject"`
		Type    string `json:"type"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
		Count   int32  `json:"count"`
	} `json:"items"`
}

type k8sNodeList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			Unschedulable bool `json:"unschedulable"`
		} `json:"spec"`
		Status struct {
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}
