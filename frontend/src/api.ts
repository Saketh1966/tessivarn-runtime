import type {
  AnalyticsResponse,
  AuditEvent,
  AuditVerifyResponse,
  BenchmarkResponse,
  GatewayEvaluateResponse,
  GatewayExecuteResponse,
  HealthResponse,
  PolicyDocument,
  SimulationRunResponse,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`HTTP ${resp.status}: ${text}`);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  health: () => requestJson<HealthResponse>("/health"),
  analytics: () => requestJson<AnalyticsResponse>("/analytics"),
  auditEvents: (params: { q?: string; decision?: string; limit?: number } = {}) => {
    const search = new URLSearchParams();
    if (params.q) search.set("q", params.q);
    if (params.decision && params.decision !== "ALL") search.set("decision", params.decision);
    search.set("limit", String(params.limit ?? 100));
    return requestJson<AuditEvent[]>(`/audit/events?${search.toString()}`);
  },
  verifyAudit: () => requestJson<AuditVerifyResponse>("/audit/verify"),
  policies: () =>
    requestJson<{ count: number; policies: PolicyDocument[]; load_errors: Record<string, string> }>(
      "/policies"
    ),
  benchmarks: () => requestJson<BenchmarkResponse>("/benchmarks"),
  runSimulation: (configuration: "A" | "B" | "C" | "all") =>
    requestJson<SimulationRunResponse>("/simulations/run", {
      method: "POST",
      body: JSON.stringify({ configuration, seed: 42 }),
    }),
  createAgent: (payload: {
    name: string;
    role: string;
    policy_id: string;
    approved_scopes: string[];
  }) =>
    requestJson<{ agent_id: string; api_token: string; role: string; policy_id: string }>(
      "/agents",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  createSession: (payload: { agent_id: string; approved_task_scope: string }) =>
    requestJson<{ session_id: string; agent_id: string; approved_task_scope: string }>(
      "/sessions",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  evaluateGateway: (payload: Record<string, unknown>) =>
    requestJson<GatewayEvaluateResponse>("/gateway/evaluate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  executeGateway: (payload: Record<string, unknown>) =>
    requestJson<GatewayExecuteResponse>("/gateway/execute", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveToken: (token: string) =>
    requestJson<{ token: string; approved: boolean }>(`/gateway/approve/${token}`, {
      method: "POST",
    }),
};
