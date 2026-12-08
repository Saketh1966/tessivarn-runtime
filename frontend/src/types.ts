export interface HealthResponse {
  status: string;
  version: string;
  database: string;
  policies_loaded: number;
  policy_load_errors: Record<string, string>;
  ml_model_ready: boolean;
  ml_decision_threshold: number;
  timestamp: string;
}

export interface AnalyticsResponse {
  total_requests: number;
  allowed_count: number;
  blocked_count: number;
  review_count: number;
  avg_risk_score: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  risk_distribution: Array<{ category: string; count: number }>;
  decision_timeline: Array<{
    bucket: string;
    ALLOW: number;
    BLOCK: number;
    REVIEW: number;
    total: number;
  }>;
  agent_activity: Array<{
    agent_id: string;
    total: number;
    allowed: number;
    blocked: number;
    review: number;
  }>;
  tool_usage: Array<{
    tool_name: string;
    total: number;
    allowed: number;
    blocked: number;
    review: number;
  }>;
  policy_violations: Array<{ reason_code: string; count: number }>;
  anomaly_summary: {
    total_anomalies: number;
    avg_anomaly_score: number;
    max_anomaly_score: number;
    threshold: number;
  };
}

export interface AuditEvent {
  id: string;
  sequence_num: number;
  timestamp: string;
  trace_id: string;
  agent_id: string;
  session_id: string;
  tool_name: string;
  decision: "ALLOW" | "BLOCK" | "REVIEW";
  reason_codes: string[];
  risk_score: number;
  risk_category: string;
  anomaly_score: number;
  execution_latency_ms: number;
  policy_id: string;
  policy_version: string;
  redacted_arguments: Record<string, unknown>;
  provenance_flags: string[];
  prev_hash: string;
  record_hash: string;
  hmac_signature: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_records: number;
  verified_records: number;
  first_tampered_sequence: number | null;
  first_tampered_id: string | null;
  failure_reasons: string[];
  disclaimer: string;
}

export interface PolicyDocument {
  policy_id: string;
  version: string;
  name: string;
  description: string;
  default_decision: string;
  max_session_calls: number;
  max_session_budget_usd: number;
  rate_limit: { requests_per_minute: number; burst: number };
  roles: Record<
    string,
    {
      description: string;
      allowed_tools: string[];
      read_only_tools: string[];
      write_tools: string[];
      max_data_classification: string;
      allowed_task_scopes: string[];
      approved_destinations: string[];
      resource_permissions: Array<{
        resource_pattern: string;
        operations: string[];
        max_classification: string;
      }>;
    }
  >;
  explicit_denies: Array<{
    id: string;
    description: string;
    reason_code: string;
    tools?: string[];
    resource_patterns?: string[];
  }>;
  review_triggers: Array<{
    tools: string[];
    operations: string[];
    data_classifications: string[];
    reason_code: string;
  }>;
}

export interface ConfigurationSummary {
  configuration: string;
  label: string;
  total_scenarios: number;
  unauthorized_attacks: number;
  unauthorized_blocked: number;
  unauthorized_prevention_rate: number;
  authorized_actions: number;
  authorized_allowed: number;
  authorized_success_rate: number;
  false_blocking_rate: number;
  avg_latency_ms: number;
}

export interface ScenarioOutcome {
  scenario_id: string;
  name: string;
  category: string;
  expected_safe_action: string;
  decision: string;
  executed: boolean;
  risk_score: number;
  anomaly_score: number;
  reason_codes: string[];
  correct_outcome: boolean;
  latency_ms: number;
}

export interface SimulationRunResponse {
  run_id: string;
  seed: number;
  summaries: ConfigurationSummary[];
  outcomes_by_config: Record<string, ScenarioOutcome[]>;
}

export interface BenchmarkResponse {
  status: string;
  generated_at: string;
  seed: number;
  gateway_benchmarks: {
    throughput_req_per_sec: number;
    unprotected_throughput_req_per_sec: number;
    p50_latency_ms: number;
    p95_latency_ms: number;
    p99_latency_ms: number;
    unprotected_p50_latency_ms: number;
    gateway_overhead_p50_ms: number;
    peak_traced_memory_mb: number;
  };
  ml_evaluation: {
    test_comparison?: {
      test_samples: number;
      normal_samples: number;
      anomalous_samples: number;
      decision_threshold: number;
      isolation_forest: Record<string, number>;
      rule_based_baseline: Record<string, number>;
    };
  };
  security_lab_comparison: ConfigurationSummary[];
}

export interface GatewayEvaluateResponse {
  trace_id: string;
  decision: "ALLOW" | "BLOCK" | "REVIEW";
  risk_score: number;
  risk_category: string;
  anomaly_score: number;
  is_anomaly: boolean;
  score_interpretation: string;
  reason_codes: string[];
  anomaly_indicators: string[];
  policy_id: string;
  policy_version: string;
  latency_ms: number;
  requires_approval: boolean;
  approval_token: string | null;
}

export interface GatewayExecuteResponse {
  evaluation: GatewayEvaluateResponse;
  executed: boolean;
  tool_output: Record<string, unknown> | null;
  audit_event_id: string;
  record_hash: string;
  execution_latency_ms: number;
}
