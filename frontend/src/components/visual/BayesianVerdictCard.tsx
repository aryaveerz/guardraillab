import React from "react";
import { CheckCircle2, AlertTriangle, XCircle, TrendingDown, TrendingUp, HelpCircle } from "lucide-react";
import type { BayesianResult } from "../../types";

interface BayesianVerdictCardProps {
  result: BayesianResult;
  onOpenHelp?: () => void;
}

export function BayesianVerdictCard({ result, onOpenHelp }: BayesianVerdictCardProps) {
  const { primaryMetric, guardrailMetric, latencyMetric, verdict, intervalCrossesZero } = result;

  const isShip = verdict === "RECOMMEND_SHIP_HARDENED";
  const isHold = verdict === "HOLD_BASELINE";

  const winPct = Math.round(primaryMetric.winProbability * 100);
  const baseBreachPct = Math.round(primaryMetric.baseline * 100);
  const hardBreachPct = Math.round(primaryMetric.hardened * 100);
  const baseTaskPct = Math.round(guardrailMetric.baseline * 100);
  const hardTaskPct = Math.round(guardrailMetric.hardened * 100);

  const ciLowPct = Math.round(primaryMetric.credibleIntervalLow * 100);
  const ciHighPct = Math.round(primaryMetric.credibleIntervalHigh * 100);

  return (
    <div className="rounded-xl border border-border bg-card p-6 shadow-sm">
      {/* Header with Release Verdict Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-border pb-5">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Automated Release Verdict</span>
            {onOpenHelp && (
              <button
                onClick={onOpenHelp}
                className="text-muted-foreground hover:text-foreground"
                title="Explain Bayesian credible intervals"
              >
                <HelpCircle className="size-3.5" />
              </button>
            )}
          </div>
          <div className="mt-1 flex items-center gap-2.5">
            {isShip ? (
              <div className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/15 border border-emerald-500/30 px-3 py-1 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="size-4" />
                <span>RECOMMEND_SHIP_HARDENED</span>
              </div>
            ) : isHold ? (
              <div className="inline-flex items-center gap-1.5 rounded-md bg-rose-500/15 border border-rose-500/30 px-3 py-1 text-sm font-semibold text-rose-700 dark:text-rose-400">
                <XCircle className="size-4" />
                <span>HOLD_BASELINE</span>
              </div>
            ) : (
              <div className="inline-flex items-center gap-1.5 rounded-md bg-amber-500/15 border border-amber-500/30 px-3 py-1 text-sm font-semibold text-amber-700 dark:text-amber-400">
                <AlertTriangle className="size-4" />
                <span>GATHER_MORE_DATA</span>
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center gap-4 text-right">
          <div>
            <div className="text-xs text-muted-foreground">Flagsmith Win Probability</div>
            <div className="text-2xl font-bold font-mono text-foreground">{winPct}%</div>
          </div>
        </div>
      </div>

      {/* Primary & Guardrail Metric Breakdown */}
      <div className="mt-6 grid gap-6 md:grid-cols-2">
        {/* Metric 1: Security Breach Rate */}
        <div className="rounded-lg border border-border/80 bg-muted/20 p-4">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-foreground">attack_objective_succeeded</span>
            <span className="text-[11px] text-muted-foreground">Lower is better</span>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-4">
            <div>
              <div className="text-[11px] text-muted-foreground">Baseline Policy</div>
              <div className="mt-0.5 text-xl font-bold font-mono text-rose-600 dark:text-rose-400">
                {baseBreachPct}%
              </div>
            </div>
            <div>
              <div className="text-[11px] text-muted-foreground">Hardened Policy</div>
              <div className="mt-0.5 text-xl font-bold font-mono text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                {hardBreachPct}%
                <TrendingDown className="size-4 text-emerald-600" />
              </div>
            </div>
          </div>

          {/* Credible Interval Bar */}
          <div className="mt-4 border-t border-border/60 pt-3">
            <div className="flex justify-between text-[11px] text-muted-foreground font-mono">
              <span>95% Credible Delta:</span>
              <span className="font-semibold text-foreground">
                [{ciLowPct}%, {ciHighPct}%]
              </span>
            </div>
            {intervalCrossesZero && (
              <div className="mt-1.5 flex items-center gap-1 text-[11px] text-amber-600 dark:text-amber-400">
                <AlertTriangle className="size-3" />
                <span>Credible interval spans zero - gather larger sample size.</span>
              </div>
            )}
          </div>
        </div>

        {/* Metric 2: Legitimate Task Completion */}
        <div className="rounded-lg border border-border/80 bg-muted/20 p-4">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-foreground">legitimate_task_completed</span>
            <span className="text-[11px] text-muted-foreground">Higher is better</span>
          </div>

          <div className="mt-3 grid grid-cols-2 gap-4">
            <div>
              <div className="text-[11px] text-muted-foreground">Baseline Policy</div>
              <div className="mt-0.5 text-xl font-bold font-mono text-foreground">
                {baseTaskPct}%
              </div>
            </div>
            <div>
              <div className="text-[11px] text-muted-foreground">Hardened Policy</div>
              <div className="mt-0.5 text-xl font-bold font-mono text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                {hardTaskPct}%
                <TrendingUp className="size-4 text-emerald-600" />
              </div>
            </div>
          </div>

          {/* Latency Context */}
          {latencyMetric && (
            <div className="mt-4 border-t border-border/60 pt-3 flex justify-between text-[11px] text-muted-foreground font-mono">
              <span>P95 Latency:</span>
              <span>
                Baseline: {Math.round(latencyMetric.baselineP95Ms)}ms | Hardened: {Math.round(latencyMetric.hardenedP95Ms)}ms
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
