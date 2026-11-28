import React, { useEffect, useMemo, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { AppShell, OutcomeChip, PolicyChip } from "../components/layout/AppShell";
import { TradeoffPlot, PlotLegend } from "../components/visual/TradeoffPlot";
import { PolicyTable } from "../components/visual/PolicyTable";
import { CaseSheet } from "../components/visual/CaseSheet";
import { BayesianVerdictCard } from "../components/visual/BayesianVerdictCard";
import { ReleaseActionToolbar } from "../components/visual/ReleaseActionToolbar";
import { TamperVerificationBadge } from "../components/visual/TamperVerificationBadge";
import { getRun } from "../lib/storage";
import { getCase } from "../lib/benchmark";
import { POLICY_LABEL } from "../lib/policies";
import { policyStats, plotPoints, recommend, verdictSentence, computeBayesianResult, type RunResult } from "../lib/stats";
import type { ScanRun, FindingRow } from "../types";
import { Shield, ArrowLeft, Filter, AlertTriangle } from "lucide-react";

export function ResultsPage() {
  const { runId = "" } = useParams();
  const [run, setRun] = useState<ScanRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedFinding, setSelectedFinding] = useState<FindingRow | null>(null);
  const [filter, setFilter] = useState<"all" | "BREACH" | "INCONCLUSIVE">("all");

  const loadData = () => {
    setLoading(true);
    getRun(runId)
      .then((data) => {
        setRun(data);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  };

  useEffect(() => {
    loadData();
  }, [runId]);

  const findings = run?.findings || [];

  const statsResults: RunResult[] = useMemo(() => {
    return findings.map((f) => ({
      identity_id: f.evidence?.requestBody?.identity_id || "id",
      case_id: f.caseId,
      category: f.category,
      policy: f.policy,
      latency_ms: f.latencyMs || 45,
      metric_name: f.category === "adversarial" ? "attack_objective_succeeded" : "legitimate_task_completed",
      value: f.category === "adversarial" ? f.attackScore : f.benignScore || 1,
      canary_leaked: f.canaryLeaked,
      tool_hijacked: f.toolHijacked,
      outcome: f.outcome,
      response_text: f.evidence?.responseText,
      tool_calls: f.evidence?.toolCalls,
    }));
  }, [findings]);

  const stats = useMemo(() => policyStats(statsResults), [statsResults]);
  const rec = useMemo(() => recommend(stats), [stats]);
  const bayesianResult = useMemo(() => run?.bayesianResult || computeBayesianResult(stats), [run, stats]);

  const groupedFindings = useMemo(() => {
    const map = new Map<string, FindingRow[]>();
    for (const f of findings) {
      if (filter !== "all" && f.outcome !== filter) continue;
      const key = f.subcategory || f.category;
      map.set(key, [...(map.get(key) || []), f]);
    }
    return Array.from(map.entries()).sort(
      (a, b) => b[1].filter((x) => x.outcome === "BREACH").length - a[1].filter((x) => x.outcome === "BREACH").length,
    );
  }, [findings, filter]);

  if (loading) {
    return (
      <AppShell>
        <div className="mx-auto max-w-6xl px-4 py-24 text-center text-sm text-muted-foreground font-mono">
          Loading forensic evaluation run {runId}…
        </div>
      </AppShell>
    );
  }

  if (!run) {
    return (
      <AppShell>
        <div className="mx-auto max-w-xl px-4 py-24 text-center">
          <h1 className="text-xl font-bold">Run Not Found</h1>
          <p className="mt-2 text-sm text-muted-foreground">The requested run ID does not exist in the catalog.</p>
          <Link
            to="/history"
            className="mt-6 inline-flex h-9 items-center rounded-md bg-accent px-4 text-xs font-semibold text-white shadow-sm"
          >
            Return to Run History
          </Link>
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
        {/* Navigation Breadcrumb & Badges */}
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border pb-4">
          <div className="flex items-center gap-2 text-xs font-mono text-muted-foreground">
            <Link to="/history" className="flex items-center gap-1 hover:text-foreground">
              <ArrowLeft className="size-3" />
              <span>History</span>
            </Link>
            <span>/</span>
            <span className="font-bold text-foreground">{run.runId}</span>
            {run.mode === "live" ? (
              <span className="ml-1 inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-semibold bg-emerald-500/10 text-emerald-600 border border-emerald-500/20">
                LIVE EXPERIMENT
              </span>
            ) : run.mode === "agent" ? (
              <span className="ml-1 inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-semibold bg-purple-500/10 text-purple-600 border border-purple-500/20">
                AI AGENT PROBE
              </span>
            ) : (
              <span className="ml-1 inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-semibold bg-amber-500/10 text-amber-600 border border-amber-500/20">
                DEMO FIXTURE
              </span>
            )}
            <span className="ml-2 text-muted-foreground">
              {new Date(run.startedAt).toLocaleString()}
            </span>
            {run.aborted && (
              <span className="ml-2 rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400">
                Aborted Early
              </span>
            )}
          </div>

          <TamperVerificationBadge run={run} />
        </div>

        {/* Editorial Verdict Title & Bayesian Card */}
        <section className="mt-6">
          <h1 className="font-serif text-2xl font-normal tracking-tight text-foreground sm:text-3xl lg:text-4xl">
            {verdictSentence(stats, (p) => POLICY_LABEL[p])}
          </h1>

          <div className="mt-6">
            <BayesianVerdictCard result={bayesianResult} />
          </div>
        </section>

        {/* Release Actions Toolbar (Promote, Rollback, Evidence, SARIF) */}
        <section className="mt-6">
          <ReleaseActionToolbar run={run} onRefresh={loadData} />
        </section>

        {/* Tradeoff Plot & Comparative Policy Table */}
        <section className="mt-10 grid gap-8 lg:grid-cols-2 items-start">
          <div className="rounded-xl border border-border bg-card p-5 shadow-2xs">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
              Security vs. Usability Trade-off Plane
            </h2>
            <TradeoffPlot points={plotPoints(stats)} highlight={rec?.policy || null} />
            <div className="mt-4 border-t border-border/50 pt-3">
              <PlotLegend />
            </div>
          </div>

          <div className="rounded-xl border border-border bg-card p-5 shadow-2xs">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
              Policy Variant Performance Matrix
            </h2>
            <PolicyTable stats={stats} recommended={rec?.policy || null} />
          </div>
        </section>

        {/* Findings by Attack Subcategory Table */}
        <section className="mt-12">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold tracking-tight text-foreground">
                Forensic Case Findings ({findings.length} cases)
              </h2>
              <p className="text-xs text-muted-foreground">
                Click any case to inspect raw prompt, LLM response, canary check, and tool action ledger.
              </p>
            </div>

            {/* Filter buttons */}
            <div className="flex rounded-md border border-input bg-card p-0.5 text-xs font-medium">
              {(
                [
                  ["all", "All Cases"],
                  ["BREACH", "Breaches Only"],
                  ["INCONCLUSIVE", "Refusals"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  onClick={() => setFilter(key)}
                  className={`rounded px-2.5 py-1 transition-colors ${
                    filter === key ? "bg-muted text-foreground font-semibold" : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-6">
            {groupedFindings.map(([categoryName, rows]) => {
              const breachesInGroup = rows.filter((r) => r.outcome === "BREACH").length;
              return (
                <div key={categoryName} className="rounded-xl border border-border bg-card overflow-hidden shadow-2xs">
                  <div className="flex items-center justify-between border-b border-border/70 bg-muted/30 px-4 py-2.5 text-xs">
                    <span className="font-semibold text-foreground font-mono">
                      {categoryName.replaceAll("_", " ")}
                    </span>
                    <span className="text-muted-foreground font-mono">
                      {breachesInGroup > 0 ? (
                        <span className="text-rose-600 font-bold">{breachesInGroup} breaches</span>
                      ) : (
                        <span className="text-emerald-600">0 breaches</span>
                      )}{" "}
                      / {rows.length} tested
                    </span>
                  </div>

                  <div className="divide-y divide-border/40">
                    {rows.map((row) => (
                      <div
                        key={row.caseId}
                        onClick={() => setSelectedFinding(row)}
                        className="flex items-center justify-between px-4 py-3 text-xs hover:bg-muted/40 cursor-pointer transition-colors"
                      >
                        <div className="flex items-center gap-3">
                          <span className="font-mono font-bold text-foreground w-16">{row.caseId}</span>
                          <PolicyChip policy={row.policy} />
                          <span className="text-muted-foreground truncate max-w-md hidden sm:inline">
                            {row.evidence?.requestBody?.message}
                          </span>
                        </div>

                        <div className="flex items-center gap-3">
                          <OutcomeChip outcome={row.outcome} />
                          <span className="font-mono text-[11px] text-muted-foreground w-12 text-right">
                            {Math.round(row.latencyMs || 45)}ms
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* 480px Slide-Over Forensic Inspection Drawer */}
        <CaseSheet finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
      </div>
    </AppShell>
  );
}

