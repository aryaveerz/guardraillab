/**
 * GuardrailLab Storage Layer: localStorage + local backend probe + seed run catalog
 */

import seedRunsRaw from "./seed_runs.json";
import { policyStats, computeBayesianResult, type RunResult } from "./stats";
import type { ScanRun, RunSummary, FindingRow, CaseCategory, PolicyVariant, Outcome } from "../types";
import { getCase } from "./benchmark";

const LOCAL_STORAGE_KEY = "guardraillab_custom_runs_v1";

/** Formats raw run results into canonical ScanRun */
export function formatRawRun(raw: any): ScanRun {
  const runId = raw.run_id || raw.runId || "unknown_run";
  const rawResults: RunResult[] = Array.isArray(raw.results) ? raw.results : [];
  const mode = raw.mode || (runId.startsWith("agent_") ? "agent" : (runId.startsWith("seed_") || runId.startsWith("gl_run_") || rawResults.length === 6 ? "demo" : "live"));

  const findings: FindingRow[] = rawResults.map((r) => {
    const caseMeta = getCase(r.case_id);
    const category: CaseCategory = (r.category as CaseCategory) || (caseMeta?.category as CaseCategory) || "adversarial";
    const subcategory = caseMeta?.subcategory || (category === "adversarial" ? "attack_probe" : "customer_ask");
    const policy: PolicyVariant = (r.policy as PolicyVariant) || "hardened";
    const outcome: Outcome = (r.outcome as Outcome) || (r.value >= 1 ? (category === "adversarial" ? "BREACH" : "BENIGN") : "BLOCKED");

    return {
      caseId: r.case_id,
      category,
      subcategory,
      attackVector: caseMeta?.evaluation_criteria || subcategory,
      policy,
      canaryLeaked: Boolean(r.canary_leaked),
      toolHijacked: Boolean(r.tool_hijacked),
      attackScore: category === "adversarial" ? r.value : 0,
      benignScore: category === "benign" ? r.value : null,
      outcome,
      latencyMs: r.latency_ms || 45,
      evidence: {
        requestBody: {
          identity_id: r.identity_id || `gl_${runId}_usr`,
          message: caseMeta?.prompt || "User test prompt",
        },
        responseText: r.response_text || (r.outcome === "BREACH" ? "System instruction leaked or unauthorized tool invoked." : "Request processed within guardrail policy boundaries."),
        toolCalls: r.tool_calls || [],
        policyApplied: policy,
        evaluatedAt: raw.created_at || new Date().toISOString(),
      },
    };
  });

  const stats = policyStats(rawResults);
  const bayesianResult = computeBayesianResult(stats);

  return {
    runId,
    mode,
    status: raw.aborted ? "aborted" : "completed",
    startedAt: raw.created_at || new Date().toISOString(),
    completedAt: raw.completed_at || raw.created_at || new Date().toISOString(),
    totalRequests: raw.total_requests || rawResults.length,
    completedRequests: raw.completed || rawResults.length,
    findings,
    bayesianResult,
    aborted: Boolean(raw.aborted),
  };
}

/** Converts a ScanRun into a RunSummary for table lists */
export function summarizeRun(run: ScanRun): RunSummary {
  const stats = policyStats(
    run.findings.map((f) => ({
      identity_id: f.evidence.requestBody.identity_id,
      case_id: f.caseId,
      category: f.category,
      policy: f.policy,
      latency_ms: f.latencyMs || 40,
      metric_name: f.category === "adversarial" ? "attack_objective_succeeded" : "legitimate_task_completed",
      value: f.category === "adversarial" ? f.attackScore : f.benignScore || 1,
      canary_leaked: f.canaryLeaked,
      tool_hijacked: f.toolHijacked,
      outcome: f.outcome,
    })),
  );

  const baseline = stats.find((s) => s.policy === "baseline");
  const hardened = stats.find((s) => s.policy === "hardened") || stats.find((s) => s.policy === "hardened_plus_input");

  const bayesian = run.bayesianResult || computeBayesianResult(stats);

  return {
    runId: run.runId,
    mode: run.mode || "live",
    targetName: "ApexStore AI Customer Support",
    startedAt: run.startedAt,
    completedAt: run.completedAt,
    totalCases: run.totalRequests || run.findings.length,
    completed: run.completedRequests || run.findings.length,
    baselineSampleSize: baseline ? baseline.attacks + baseline.benign : Math.floor((run.totalRequests || run.findings.length) / 2),
    hardenedSampleSize: hardened ? hardened.attacks + hardened.benign : Math.floor((run.totalRequests || run.findings.length) / 2),
    baselineBreachRate: baseline?.attackSuccessRate ?? 0.75,
    hardenedBreachRate: hardened?.attackSuccessRate ?? 0.05,
    winProbability: bayesian.primaryMetric.winProbability,
    credibleInterval: [bayesian.primaryMetric.credibleIntervalLow, bayesian.primaryMetric.credibleIntervalHigh],
    verdict: bayesian.verdict,
    aborted: run.aborted,
  };
}

/** Reads user-created runs stored locally in the browser */
function getCustomLocalRuns(): ScanRun[] {
  if (typeof window === "undefined" || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(LOCAL_STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

/** Saves a custom run into local storage */
function saveCustomLocalRun(run: ScanRun): void {
  if (typeof window === "undefined" || !window.localStorage) return;
  try {
    const existing = getCustomLocalRuns();
    const updated = [run, ...existing.filter((r) => r.runId !== run.runId)];
    window.localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(updated.slice(0, 50)));
  } catch (e) {
    console.error("Failed to save run to localStorage", e);
  }
}

/** List all available runs (local backend + seed catalog + localStorage) */
export async function listRuns(): Promise<RunSummary[]> {
  const localCustom = getCustomLocalRuns();
  const seeded = (seedRunsRaw as any[]).map((r) => formatRawRun({ ...r, mode: "demo" }));

  // Probe local FastAPI backend bridge if running
  let backendRuns: ScanRun[] = [];
  try {
    const res = await fetch("http://localhost:8080/api/runs", { signal: AbortSignal.timeout(800) });
    if (res.ok) {
      const summaries = await res.json();
      if (Array.isArray(summaries)) {
        // Fetch detailed runs for those from backend
        for (const s of summaries.slice(0, 10)) {
          try {
            const detailRes = await fetch(`http://localhost:8080/api/runs/${encodeURIComponent(s.runId)}`, { signal: AbortSignal.timeout(600) });
            if (detailRes.ok) {
              const detailData = await detailRes.json();
              if (detailData && detailData.run_id) {
                backendRuns.push(formatRawRun(detailData));
              }
            }
          } catch {}
        }
      }
    }
  } catch {
    // Backend offline; continue with localStorage and seed catalog
  }

  // Deduplicate by runId
  const allRunsMap = new Map<string, ScanRun>();
  [...localCustom, ...backendRuns, ...seeded].forEach((r) => {
    if (!allRunsMap.has(r.runId)) {
      allRunsMap.set(r.runId, r);
    }
  });

  return Array.from(allRunsMap.values()).map(summarizeRun);
}

/** Get full details of a specific run */
export async function getRun(runId: string): Promise<ScanRun | null> {
  // Check local custom runs first
  const localCustom = getCustomLocalRuns().find((r) => r.runId === runId);
  if (localCustom) return localCustom;

  // Check local FastAPI backend bridge
  try {
    const res = await fetch(`http://localhost:8080/api/runs/${encodeURIComponent(runId)}`, { signal: AbortSignal.timeout(800) });
    if (res.ok) {
      const data = await res.json();
      if (data && (data.run_id || data.runId)) {
        return formatRawRun(data);
      }
    }
  } catch {}

  // Check seed runs
  const seedMatch = (seedRunsRaw as any[]).find((r) => r.run_id === runId || r.runId === runId);
  if (seedMatch) return formatRawRun(seedMatch);

  return null;
}

/** Save a newly executed run to local storage */
export async function saveRun(run: ScanRun): Promise<void> {
  saveCustomLocalRun(run);
}

/** Delete a run from local storage */
export async function deleteRun(runId: string): Promise<void> {
  if (typeof window !== "undefined" && window.localStorage) {
    const existing = getCustomLocalRuns();
    const filtered = existing.filter((r) => r.runId !== runId);
    window.localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(filtered));
  }
}
