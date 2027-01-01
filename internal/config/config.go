package config

import (
	"flag"
	"os"
	"strconv"
	"time"
)

// Mode controls whether Sentinel connects to a real Kubernetes API server or
// runs the built-in fault-injecting cluster simulator.
type Mode string

const (
	ModeKube     Mode = "kube"
	ModeSimulate Mode = "simulate"
)

// Config holds runtime configuration for the Sentinel operator.
type Config struct {
	Mode              Mode
	ListenAddr        string
	Namespace         string // Empty means watch all namespaces.
	ReconcileInterval time.Duration
	VerifyWindow      time.Duration
	VerifyAttempts    int
	Kubeconfig        string
	WebhookURL        string
	AutoInjectDemo    bool
	DefaultDryRun     bool
	MaxAuditEvents    int
}

// Parse reads configuration from CLI flags with environment variable defaults.
func Parse(args []string) (Config, error) {
	cfg := Config{
		Mode:              Mode(envOr("SENTINEL_MODE", string(ModeSimulate))),
		ListenAddr:        envOr("SENTINEL_LISTEN_ADDR", ":8080"),
		Namespace:         os.Getenv("SENTINEL_NAMESPACE"),
		ReconcileInterval: envDuration("SENTINEL_RECONCILE_INTERVAL", 3*time.Second),
		VerifyWindow:      envDuration("SENTINEL_VERIFY_WINDOW", 2*time.Second),
		VerifyAttempts:    envInt("SENTINEL_VERIFY_ATTEMPTS", 4),
		Kubeconfig:        os.Getenv("KUBECONFIG"),
		WebhookURL:        os.Getenv("SENTINEL_WEBHOOK_URL"),
		AutoInjectDemo:    envBool("SENTINEL_AUTO_INJECT", true),
		DefaultDryRun:     envBool("SENTINEL_DRY_RUN", false),
		MaxAuditEvents:    envInt("SENTINEL_MAX_AUDIT_EVENTS", 500),
	}

	fs := flag.NewFlagSet("sentinel", flag.ContinueOnError)
	modeStr := string(cfg.Mode)
	fs.StringVar(&modeStr, "mode", modeStr, "operating mode: simulate or kube")
	fs.StringVar(&cfg.ListenAddr, "addr", cfg.ListenAddr, "HTTP listen address for dashboard, API, and /metrics")
	fs.StringVar(&cfg.Namespace, "namespace", cfg.Namespace, "namespace to watch (empty = all namespaces)")
	fs.DurationVar(&cfg.ReconcileInterval, "reconcile-interval", cfg.ReconcileInterval, "operator reconciliation loop interval")
	fs.DurationVar(&cfg.VerifyWindow, "verify-window", cfg.VerifyWindow, "interval between post-remediation SLO verification probes")
	fs.IntVar(&cfg.VerifyAttempts, "verify-attempts", cfg.VerifyAttempts, "number of probes before declaring remediation successful or rolling back")
	fs.StringVar(&cfg.Kubeconfig, "kubeconfig", cfg.Kubeconfig, "path to kubeconfig file (kube mode)")
	fs.StringVar(&cfg.WebhookURL, "webhook-url", cfg.WebhookURL, "optional Slack/Discord/generic webhook URL for incident alerts")
	fs.BoolVar(&cfg.AutoInjectDemo, "auto-inject", cfg.AutoInjectDemo, "automatically inject periodic faults in simulate mode")
	fs.BoolVar(&cfg.DefaultDryRun, "dry-run", cfg.DefaultDryRun, "override policies to run in dry-run observation mode")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	cfg.Mode = Mode(modeStr)
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}
