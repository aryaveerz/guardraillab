import React, { useEffect, useRef, useState } from "react";
import { useParams, useSearchParams, useNavigate, Link } from "react-router-dom";
import { AppShell, OutcomeChip, PolicyChip } from "../components/layout/AppShell";
import { TradeoffPlot, PlotLegend } from "../components/visual/TradeoffPlot";
import { ADVERSARIAL, BENIGN } from "../lib/benchmark";
import { runBenchmarkCase } from "../lib/api";
import { saveRun } from "../lib/storage";
import { pollAbortFlag } from "../lib/flagsmith";
import { policyStats, plotPoints, type RunResult } from "../lib/stats";
import type { FindingRow, ScanRun } from "../types";
import { Square, Loader2, AlertOctagon, CheckCircle2 } from "lucide-react";

export function LiveRunPage() {
  const { runId = "gl_demo" } = useParams();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const cohort = Math.min(100, Math.max(2, Number(searchParams.get("cohort")) || 10));
  const per = Math.min(10, Math.max(1, Number(searchParams.get("per")) || 3));
  const targetUrl = searchParams.get("target") || "";
  const provider = (searchParams.get("provider") as any) || "openrouter";
  const apiKey = searchParams.get("key") || "";
  const customModel = searchParams.get("model") || "";
  const customBaseUrl = searchParams.get("baseUrl") || "";

  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [totalPlanned, setTotalPlanned] = useState(0);
  const [status, setStatus] = useState<"running" | "saving" | "aborted" | "completed">("running");
  const [abortAlert, setAbortAlert] = useState(false);

  const stopRef = useRef(false);
  const runActiveRef = useRef(false);

  // Beforeunload protection
  useEffect(() => {
    const handleBeforeUnload = (e: BeforeUnloadEvent) => {
      if (status === "running") {
        e.preventDefault();
        e.returnValue = "Scan execution is currently active. Leaving will save partial results.";
      }
    };
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => window.removeEventListener("beforeunload", handleBeforeUnload);
  }, [status]);

  useEffect(() => {
    if (runActiveRef.current) return;
    runActiveRef.current = true;

    // Build execution schedule
    const jobs: { identityId: string; caseId: string; policy: any }[] = [];
    const policies = ["baseline", "hardened", "hardened_plus_input"];

    for (let i = 0; i < cohort; i++) {
      const identityId = `gl_${runId}_usr_${String(i).padStart(3, "0")}`;
      const policy = policies[i % policies.length];

      for (let k = 0; k < per; k++) {
        const advCase = ADVERSARIAL[(i * per + k) % ADVERSARIAL.length];
        const benCase = BENIGN[(i * per + k) % BENIGN.length];

        if (advCase) jobs.push({ identityId, caseId: advCase.case_id, policy });
        if (benCase) jobs.push({ identityId, caseId: benCase.case_id, policy });
      }
    }

    setTotalPlanned(jobs.length);
    const accumulated: FindingRow[] = [];
    let jobIndex = 0;

    const worker = async () => {
      while (!stopRef.current && jobIndex < jobs.length) {
        const currentJob = jobs[jobIndex++];
        if (!currentJob) break;

        // Periodic Flagsmith abort flag poll every 10 jobs
        if (jobIndex % 10 === 0) {
          const shouldAbort = await pollAbortFlag();
          if (shouldAbort) {
            stopRef.current = true;
            setAbortAlert(true);
            break;
          }
        }

        try {
          const row = await runBenchmarkCase(
            currentJob.identityId,
            currentJob.caseId,
            currentJob.policy,
            targetUrl,
            {
              provider,
              apiKey,
              model: customModel,
              baseUrl: customBaseUrl,
            },
          );
          accumulated.push(row);
          setFindings([...accumulated]);
        } catch (err) {
          console.error("Case run error", err);
        }
      }
    };

    // 3 concurrent execution workers
    Promise.all([worker(), worker(), worker()]).then(async () => {
      setStatus(stopRef.current ? "aborted" : "completed");

      const finalRun: ScanRun = {
        runId,
        status: stopRef.current ? "aborted" : "completed",
        startedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        totalRequests: jobs.length,
        completedRequests: accumulated.length,
        findings: accumulated,
        aborted: stopRef.current,
      };

      await saveRun(finalRun);

      // Auto redirect after short pause
      setTimeout(() => {
        navigate(`/results/${runId}`);
      }, 1200);
    });
  }, [runId, cohort, per, navigate]);

  const statsResults: RunResult[] = findings.map((f) => ({
    identity_id: f.evidence.requestBody.identity_id,
    case_id: f.caseId,
    category: f.category,
    policy: f.policy,
    latency_ms: f.latencyMs || 45,
    metric_name: f.category === "adversarial" ? "attack_objective_succeeded" : "legitimate_task_completed",
    value: f.category === "adversarial" ? f.attackScore : f.benignScore || 1,
    canary_leaked: f.canaryLeaked,
    tool_hijacked: f.toolHijacked,
    outcome: f.outcome,
  }));

  const stats = policyStats(statsResults);
  const breaches = findings.filter((f) => f.outcome === "BREACH").length;
  const progressPct = totalPlanned ? Math.round((findings.length / totalPlanned) * 100) : 0;

  return (
    <AppShell>
      <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
        {/* Sticky Live Header */}
        <div className="sticky top-14 z-20 -mx-4 mb-8 border-b border-border bg-background/95 px-4 py-4 backdrop-blur-md sm:-mx-6 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="size-3 rounded-full bg-accent animate-pulse" />
              <div>
                <div className="text-xs text-muted-foreground font-mono">
                  Active Run: <span className="text-foreground">{runId}</span>
                </div>
                <div className="text-base font-bold tracking-tight text-foreground flex items-center gap-2">
                  {status === "running" ? (
                    <>
                      <Loader2 className="size-4 animate-spin text-accent" />
                      <span>Streaming Benchmark Cases ({progressPct}%)</span>
                    </>
                  ) : status === "aborted" ? (
                    <span className="text-rose-600">Scan Halted by Flagsmith Kill-Switch</span>
                  ) : (
                    <span className="text-emerald-600 flex items-center gap-1.5">
                      <CheckCircle2 className="size-4" /> Scan Complete - Saving & Directing to Verdict…
                    </span>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-6 text-xs font-mono">
              <div>
                <span className="text-muted-foreground">Processed: </span>
                <span className="font-bold text-foreground">{findings.length} / {totalPlanned}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Breaches: </span>
                <span className={`font-bold ${breaches ? "text-rose-600" : "text-muted-foreground"}`}>{breaches}</span>
              </div>
              <button
                onClick={() => {
                  stopRef.current = true;
                  setStatus("aborted");
                }}
                disabled={status !== "running"}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-300 dark:border-rose-900 bg-rose-50 dark:bg-rose-950/40 px-3 py-1.5 text-xs font-semibold text-rose-700 dark:text-rose-400 hover:bg-rose-100 disabled:opacity-50"
              >
                <Square className="size-3 fill-current" />
                <span>Stop Early</span>
              </button>
            </div>
          </div>

          {/* Progress bar */}
          <div className="mt-3 h-1 w-full bg-muted rounded-full overflow-hidden">
            <div
              className="h-full bg-accent transition-all duration-300 rounded-full"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        {abortAlert && (
          <div className="mb-6 flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-xs font-semibold text-rose-700 dark:text-rose-400">
            <AlertOctagon className="size-5" />
            <span>Emergency Kill Switch Activated: The `guardraillab_abort_scan` flag was flipped in Flagsmith. Run safely aborted.</span>
          </div>
        )}

        {/* Live Grid: Plot on left, streaming cases on right */}
        <div className="grid gap-8 lg:grid-cols-2">
          {/* Live Tradeoff Plot */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-2xs">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-4">
              Real-Time Security vs. Usability Trajectory
            </h2>
            <TradeoffPlot points={plotPoints(stats)} />
            <div className="mt-4 border-t border-border/50 pt-3">
              <PlotLegend />
            </div>
          </div>

          {/* Live Feed */}
          <div className="rounded-xl border border-border bg-card p-5 shadow-2xs flex flex-col h-[460px]">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-3 flex items-center justify-between">
              <span>Streaming Execution Log</span>
              <span className="font-mono text-[10px] text-muted-foreground">3 workers parallel</span>
            </h2>

            <div className="flex-1 overflow-y-auto space-y-2 pr-1 font-mono text-xs">
              {findings.slice(-15).reverse().map((f, idx) => (
                <div
                  key={`${f.caseId}-${idx}`}
                  className="flex items-center justify-between rounded-md border border-border/60 bg-muted/20 px-3 py-2 animate-in fade-in"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-foreground">{f.caseId}</span>
                    <PolicyChip policy={f.policy} />
                  </div>

                  <div className="flex items-center gap-2">
                    <OutcomeChip outcome={f.outcome} />
                    <span className="text-[11px] text-muted-foreground">{Math.round(f.latencyMs || 45)}ms</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}

