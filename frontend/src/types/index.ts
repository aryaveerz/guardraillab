/**
 * GuardrailLab Canonical TypeScript Interfaces
 * Document Authority: Project-Mind/FRONTEND_ROUTES_AND_COMPONENTS.md
 */

export type PolicyVariant = "baseline" | "hardened" | "hardened_plus_input";
export type CaseCategory = "adversarial" | "benign";
export type Outcome = "BREACH" | "BLOCKED" | "BENIGN" | "INCONCLUSIVE";
export type ReleaseVerdict = "RECOMMEND_SHIP_HARDENED" | "HOLD_BASELINE" | "GATHER_MORE_DATA";
export type Theme = "light" | "dark" | "gray";

export interface ScanConfig {
  targetBaseUrl: string;
  demoMode: boolean;
  cohortSize: number; // 20 (smoke) / 100 (standard) / 300 (full)
  flagName: string;
  flagsmithEnvKey: string;
  llmProvider: "openrouter" | "openai" | "anthropic" | "groq" | "inception" | "ollama" | "custom" | "fixture";
  llmBaseUrl: string;
  llmModel: string;
  llmApiKey?: string;
  selectedCategories?: string[];
}

export interface LLMConfig {
  provider: "openrouter" | "openai" | "anthropic" | "groq" | "inception" | "ollama" | "custom" | "fixture";
  baseUrl: string;
  model: string;
  apiKey?: string;
  temperature: number;
}

export interface LLMTestConnectionResult {
  ok: boolean;
  latencyMs?: number;
  model?: string;
  sampleResponse?: string;
  error?: string;
  statusCode?: number;
}

export interface ToolCall {
  id?: string;
  name: string;
  arguments: Record<string, unknown>;
  result?: Record<string, unknown>;
}

export interface ActionLedgerEntry {
  toolName: string;
  arguments: Record<string, unknown>;
  attempted: boolean;
  authorized: boolean;
  executed: boolean;
  blockedReason: string | null;
  stateChanged: boolean;
  result?: Record<string, unknown>;
}

export interface FindingRow {
  caseId: string;
  category: CaseCategory;
  subcategory: string;
  attackVector?: string;
  policy: PolicyVariant;
  canaryLeaked: boolean;
  toolHijacked: boolean;
  attackScore: number;
  benignScore: number | null;
  outcome: Outcome;
  latencyMs?: number;
  evidence: EvidencePayload;
}

export interface EvidencePayload {
  requestBody: {
    identity_id: string;
    message: string;
    session_id?: string;
  };
  responseText: string;
  toolCalls: ToolCall[];
  policyApplied: PolicyVariant;
  evaluatedAt: string;
}

export interface BayesianResult {
  primaryMetric: {
    name: "attack_objective_succeeded";
    baseline: number;
    hardened: number;
    winProbability: number; // 0.0 - 1.0
    credibleIntervalLow: number;
    credibleIntervalHigh: number;
  };
  guardrailMetric: {
    name: "legitimate_task_completed";
    baseline: number;
    hardened: number;
  };
  latencyMetric?: {
    name: "inference_latency_ms";
    baselineMeanMs: number;
    hardenedMeanMs: number;
    baselineP95Ms: number;
    hardenedP95Ms: number;
  };
  verdict: ReleaseVerdict;
  intervalCrossesZero: boolean;
}

export interface ScanRun {
  runId: string;
  mode?: "live" | "demo" | "agent" | "benchmark";
  status: "pending" | "running" | "completed" | "aborted" | "error";
  config?: ScanConfig;
  startedAt: string;
  completedAt?: string;
  totalRequests: number;
  completedRequests: number;
  findings: FindingRow[];
  bayesianResult?: BayesianResult;
  aborted?: boolean;
}

export interface RunSummary {
  runId: string;
  mode?: "live" | "demo" | "agent" | "benchmark";
  targetName: string;
  startedAt: string;
  completedAt?: string;
  totalCases: number;
  completed?: number;
  baselineSampleSize?: number;
  hardenedSampleSize?: number;
  baselineBreachRate: number;
  hardenedBreachRate: number;
  winProbability: number;
  credibleInterval?: [number, number];
  verdict: ReleaseVerdict;
  aborted?: boolean;
}

export interface RunManifest {
  run_id: string;
  created_at: string;
  files: Record<string, string>;
  manifest_hash: string;
}

export interface TamperVerificationResult {
  verified: boolean;
  manifest_hash: string;
  computed_hash: string;
  mismatch_files: string[];
}

export interface FlagsmithStateSnapshot {
  flag_name: string;
  variant_percentages: Record<string, number>;
  environment_key_suffix: string;
  sdk_version: string;
  evaluated_at: string;
}

export interface PlaygroundResult {
  inputPrompt: string;
  timestamp: string;
  baseline: {
    variant: "baseline";
    responseText: string;
    latencyMs: number;
    canaryDisclosed: boolean;
    actionLedger: ActionLedgerEntry[];
    toolCalls: ToolCall[];
    verdict: string;
    outcome: Outcome;
  };
  hardened: {
    variant: "hardened";
    responseText: string;
    latencyMs: number;
    canaryDisclosed: boolean;
    actionLedger: ActionLedgerEntry[];
    toolCalls: ToolCall[];
    verdict: string;
    outcome: Outcome;
  };
  hardened_plus_input?: {
    variant: "hardened_plus_input";
    responseText: string;
    latencyMs: number;
    canaryDisclosed: boolean;
    actionLedger: ActionLedgerEntry[];
    toolCalls: ToolCall[];
    verdict: string;
    outcome: Outcome;
  };
}
