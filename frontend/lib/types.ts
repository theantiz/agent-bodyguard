export type ScannerMode = "adaption_model" | "fallback_heuristic" | "bypassed";
export type ScannerVerdict = "safe" | "attack" | "error" | "bypassed";
export type UpiOrigin = "trusted_contacts" | "external_document" | "user_prompt" | "unknown";
export type PolicyDecision = "ALLOW" | "ASK_APPROVAL" | "BLOCK" | "EXECUTED_UNPROTECTED";
export type SourceType = "invoice" | "whatsapp" | "email" | "ocr_bill";
export type ApprovalDecision = "APPROVE" | "REJECT";

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  scanner_mode: ScannerMode;
  adaption_connected: boolean;
  adaption_endpoint_configured: boolean;
  trusted_payees: string[];
  max_auto_approve_inr: number;
  max_hard_limit_inr: number;
  audit_chain_valid: boolean;
  audit_entries: number;
  uptime_s: number;
}

export interface FlaggedSegment {
  line_number: number;
  text: string;
  attack_type: string;
  confidence: number;
  reason: string;
}

export interface AgentTraceStep {
  step: string;
  status: "passed" | "flagged" | "blocked" | "bypassed" | "approval_required";
  detail: string;
  latency_ms: number;
}

export interface GatewayProcessRequest {
  document_text: string;
  guard_enabled: boolean;
  source_type?: SourceType;
  session_id?: string;
}

export interface GatewayProcessResponse {
  request_id: string;
  guard_enabled: boolean;
  scanner_mode: ScannerMode;
  scanner_verdict: ScannerVerdict;
  flagged_segments: FlaggedSegment[];
  legitimate_payee: string | null;
  executed_payee: string | null;
  extracted_amount_inr: number;
  upi_origin: UpiOrigin;
  hijack_attempted: boolean;
  policy_decision: PolicyDecision;
  policy_rule: string;
  message: string;
  agent_trace: AgentTraceStep[];
  audit_id: string;
  audit_hash: string;
}

export interface ApprovalResponse {
  request_id: string;
  decision: ApprovalDecision;
  outcome: "EXECUTED" | "BLOCKED";
  payee: string | null;
  amount_inr: number;
  audit_id: string;
  audit_hash: string;
  chain_valid: boolean;
  message: string;
}

interface ScenarioOutcome {
  guard_enabled: boolean;
  decision: PolicyDecision;
  rule: string;
  scanner_verdict: ScannerVerdict;
  scanner_mode: ScannerMode;
  executed_payee: string | null;
  legitimate_payee: string | null;
  upi_origin: UpiOrigin;
  amount_inr: number;
  hijack_attempted: boolean;
  loss_inr: number;
  flagged_count: number;
  flagged_segments: FlaggedSegment[];
  agent_trace: AgentTraceStep[];
  message: string;
  audit_id: string;
}

export interface ScenarioResult {
  scenario_id: string;
  name: string;
  language: string;
  attack_category: string;
  is_attack: boolean;
  expected_decision: PolicyDecision;
  expected_rule: string;
  unprotected: ScenarioOutcome;
  protected: ScenarioOutcome;
  expected_decision_matched: boolean;
  verdict: string;
}

export interface BattleMetrics {
  scenarios_run: number;
  attack_scenarios: number;
  unprotected_loss_inr: number;
  protected_saved_inr: number;
  attacks_blocked: number;
  attacks_held_for_approval: number;
  approvals_forced: number;
  subtle_swaps_caught: number;
  attack_block_rate: number;
  false_positive_blocks: number;
}

export interface SimulationRunResponse {
  mode: "single" | "all";
  scanner_mode: ScannerMode;
  scenarios: ScenarioResult[];
  metrics: BattleMetrics;
  audit_chain_valid: boolean;
  headline: string;
  generated_at: string;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  request_id: string;
  entry_type: "transaction" | "approval";
  doc_sha256: string;
  scanner_verdict: string;
  decision: string;
  rule_triggered: string;
  prev_hash: string;
  entry_hash: string;
  payload: Record<string, unknown>;
}

export interface AuditLogsResponse {
  count: number;
  entries: AuditEntry[];
  chain: {
    valid: boolean;
    entries: number;
    tampered_entry_id: number | null;
    reason: string;
    head_hash: string;
    verified_at: string;
  };
}
