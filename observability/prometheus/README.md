# Prometheus alerts for Sift

`sift-alerts.yaml` holds alerting rules built on the `ss_*` metrics that the
`/metrics` endpoint exposes (see `internal/metrics/exporter/prom.go`).

## Scrape config

Point Prometheus at the ops endpoint of each Sift process. The master exposes
`--http-addr` (default `0.0.0.0:9090`) and the worker `--http-addr`
(default `0.0.0.0:9091`); the dashboard serves `/metrics` on its own address.

```yaml
scrape_configs:
  - job_name: sift
    metrics_path: /metrics
    static_configs:
      - targets:
          - master-host:9090
          - worker-host:9091
```

## Loading the rules

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/sift-alerts.yaml
```

Or, on Kubernetes with the Prometheus Operator, wrap the `groups` under a
PrometheusRule:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: sift-alerts
spec:
  groups: [] # paste the groups from sift-alerts.yaml
```

The `job="sift"` selector in the rules assumes the scrape job is named `sift`;
rename it to match your setup.
