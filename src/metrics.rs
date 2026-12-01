//! In-process counters exposed in Prometheus text format at `/metrics`.
//! Counters start at zero when the server starts (as Prometheus expects);
//! the dashboard uses the database for history instead.

use std::collections::BTreeMap;
use std::sync::Mutex;

const BUCKETS: [f64; 10] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 120.0];

#[derive(Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// (status, mode) -> count
    executions: BTreeMap<(String, String), u64>,
    /// histogram of execution durations (seconds)
    buckets: [u64; BUCKETS.len()],
    sum_seconds: f64,
    count: u64,
    /// node type -> failures
    node_failures: BTreeMap<String, u64>,
    webhook_auth_failures: u64,
}

impl Metrics {
    pub fn execution(&self, status: &str, mode: &str, seconds: f64) {
        let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        *m.executions.entry((status.to_string(), mode.to_string())).or_default() += 1;
        for (i, b) in BUCKETS.iter().enumerate() {
            if seconds <= *b {
                m.buckets[i] += 1;
            }
        }
        m.sum_seconds += seconds;
        m.count += 1;
    }

    pub fn node_failure(&self, node_type: &str) {
        let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        *m.node_failures.entry(node_type.to_string()).or_default() += 1;
    }

    pub fn webhook_auth_failure(&self) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).webhook_auth_failures += 1;
    }

    /// Prometheus exposition format. `gauges` are point-in-time values supplied by the caller.
    pub fn render(&self, gauges: &[(&str, &str, f64)]) -> String {
        let m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut s = String::new();
        s.push_str("# HELP n8r_executions_total Executions finished since the server started.\n# TYPE n8r_executions_total counter\n");
        for ((status, mode), n) in &m.executions {
            s.push_str(&format!("n8r_executions_total{{status=\"{}\",mode=\"{}\"}} {n}\n", esc(status), esc(mode)));
        }
        s.push_str("# HELP n8r_execution_duration_seconds Execution duration.\n# TYPE n8r_execution_duration_seconds histogram\n");
        for (i, b) in BUCKETS.iter().enumerate() {
            s.push_str(&format!("n8r_execution_duration_seconds_bucket{{le=\"{b}\"}} {}\n", m.buckets[i]));
        }
        s.push_str(&format!("n8r_execution_duration_seconds_bucket{{le=\"+Inf\"}} {}\n", m.count));
        s.push_str(&format!("n8r_execution_duration_seconds_sum {}\nn8r_execution_duration_seconds_count {}\n", m.sum_seconds, m.count));
        s.push_str("# HELP n8r_node_failures_total Node failures by node type.\n# TYPE n8r_node_failures_total counter\n");
        for (t, n) in &m.node_failures {
            s.push_str(&format!("n8r_node_failures_total{{type=\"{}\"}} {n}\n", esc(t)));
        }
        s.push_str(&format!(
            "# HELP n8r_webhook_auth_failures_total Rejected webhook calls.\n# TYPE n8r_webhook_auth_failures_total counter\nn8r_webhook_auth_failures_total {}\n",
            m.webhook_auth_failures
        ));
        for (name, help, v) in gauges {
            s.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n"));
        }
        s
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        let m = Metrics::default();
        m.execution("success", "webhook", 0.2);
        m.execution("error", "schedule", 3.0);
        m.node_failure("httpRequest");
        let out = m.render(&[("n8r_workflows_active", "Active workflows.", 2.0)]);
        assert!(out.contains("n8r_executions_total{status=\"success\",mode=\"webhook\"} 1"));
        assert!(out.contains("n8r_execution_duration_seconds_bucket{le=\"0.25\"} 1"));
        assert!(out.contains("n8r_execution_duration_seconds_bucket{le=\"+Inf\"} 2"));
        assert!(out.contains("n8r_node_failures_total{type=\"httpRequest\"} 1"));
        assert!(out.contains("n8r_workflows_active 2"));
    }
}
