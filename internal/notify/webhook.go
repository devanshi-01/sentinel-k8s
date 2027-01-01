package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/k8s-sentinel/sentinel/internal/api"
)

// Notifier dispatches incident lifecycle notifications to an optional webhook endpoint.
type Notifier struct {
	webhookURL string
	client     *http.Client
	logger     *slog.Logger
}

func New(webhookURL string, logger *slog.Logger) *Notifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &Notifier{
		webhookURL: webhookURL,
		client:     &http.Client{Timeout: 5 * time.Second},
		logger:     logger,
	}
}

func (n *Notifier) SendIncident(ctx context.Context, inc api.IncidentReport) {
	if n == nil || n.webhookURL == "" {
		return
	}
	payload := map[string]any{
		"text": fmt.Sprintf("[Sentinel] %s — %s/%s (%s, confidence %.0f%%)",
			inc.Phase, inc.Namespace, inc.Workload, inc.RootCause.Category, inc.RootCause.Confidence*100),
		"incident": inc,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		n.logger.Warn("webhook delivery failed", "err", err)
		return
	}
	_ = resp.Body.Close()
}
