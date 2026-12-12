import type {
  ApprovalDecision,
  ApprovalResponse,
  AuditLogsResponse,
  GatewayProcessRequest,
  GatewayProcessResponse,
  HealthResponse,
  SimulationRunResponse,
} from "./types";

export const apiBase = (process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");

export const inr = new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR" });
export const percent = new Intl.NumberFormat("en-IN", { style: "percent", maximumFractionDigits: 2 });

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(apiBase + path, { cache: "no-store", ...options });
  } catch (error) {
    if (options?.signal?.aborted) throw error;
    throw new Error("Could not reach the gateway at " + apiBase + ".");
  }

  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const fallback = "Gateway returned HTTP " + response.status + ".";
    const detail = body?.detail;
    const message = Array.isArray(detail)
      ? detail.map((item: { msg: string }) => item.msg).join(" ")
      : typeof detail === "string" ? detail : fallback;
    throw new ApiError(response.status, message || fallback);
  }

  return response.json();
}

function post<T>(path: string, payload: object) {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export const getHealth = (signal: AbortSignal) => request<HealthResponse>("/health", { signal });
export const getAuditLogs = (signal: AbortSignal) => request<AuditLogsResponse>("/v1/audit/logs", { signal });
export const processInvoice = (payload: GatewayProcessRequest) =>
  post<GatewayProcessResponse>("/v1/gateway/process", payload);
export const resolveApproval = (requestId: string, decision: ApprovalDecision) =>
  post<ApprovalResponse>("/v1/gateway/approve", { request_id: requestId, decision });
export const runBattle = () => post<SimulationRunResponse>("/v1/simulation/run", { scenario_id: "ALL" });
