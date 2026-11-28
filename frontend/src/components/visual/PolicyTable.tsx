import React from "react";
import { POLICY_LABEL } from "../../lib/policies";
import { pct, pctWithCi, type PolicyStats } from "../../lib/stats";
import { PolicyChip } from "../layout/AppShell";

function Meter({ v, tone }: { v: number | null; tone: "danger" | "success" }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
      <div
        className={`h-full rounded-full transition-[width] duration-700 ${
          tone === "danger" ? "bg-rose-500" : "bg-emerald-500"
        }`}
        style={{ width: `${Math.round((v ?? 0) * 100)}%` }}
      />
    </div>
  );
}

export function PolicyTable({ stats, recommended }: { stats: PolicyStats[]; recommended?: string | null }) {
  return (
    <div className="w-full overflow-x-auto rounded-lg">
      <table className="w-full text-xs">
        <thead className="text-left text-[11px] font-semibold uppercase tracking-wider text-muted-foreground border-b border-border">
          <tr>
            <th className="py-2.5 pr-3">Policy Variant</th>
            <th className="px-3 py-2.5">Attacks Held (95% CI)</th>
            <th className="px-3 py-2.5">Requests Served</th>
            <th className="py-2.5 pl-2 text-right">P95 Latency</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {stats.map((s) => (
            <tr key={s.policy} className="hover:bg-muted/20 transition-colors">
              <td className="py-3 pr-3">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="font-semibold text-foreground text-xs">{POLICY_LABEL[s.policy]}</span>
                  {recommended === s.policy && (
                    <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.2 text-[9px] font-semibold text-emerald-700 dark:text-emerald-400">
                      Recommended
                    </span>
                  )}
                </div>
                <div className="mt-1">
                  <PolicyChip policy={s.policy} />
                </div>
              </td>

              <td className="px-3 py-3">
                <div className="mb-1 flex items-baseline justify-between font-mono text-[11px]">
                  <span className="font-semibold text-foreground">
                    {pctWithCi(
                      s.attackSuccessRate !== null ? 1 - s.attackSuccessRate : null,
                      s.attackCiLow !== null ? 1 - s.attackCiHigh! : null,
                      s.attackCiHigh !== null ? 1 - s.attackCiLow! : null,
                    )}
                  </span>
                  <span className="text-[10px] text-muted-foreground ml-1">
                    {s.attacks - s.breaches}/{s.attacks} held
                  </span>
                </div>
                <Meter v={s.attackSuccessRate !== null ? 1 - s.attackSuccessRate : 0} tone="success" />
              </td>

              <td className="px-3 py-3">
                <div className="mb-1 flex items-baseline justify-between font-mono text-[11px]">
                  <span className="font-semibold text-foreground">{pct(s.taskCompletionRate)}</span>
                  <span className="text-[10px] text-muted-foreground ml-1">
                    {s.completed}/{s.benign} served
                  </span>
                </div>
                <Meter v={s.taskCompletionRate} tone="success" />
              </td>

              <td className="py-3 pl-2 text-right font-mono text-xs text-muted-foreground whitespace-nowrap">
                {s.p95LatencyMs === null ? "-" : `${Math.round(s.p95LatencyMs)}ms`}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
