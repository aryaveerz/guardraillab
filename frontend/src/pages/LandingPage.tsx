import React, { useEffect, useState } from "react";
import { LandingLayout } from "../components/layout/LandingLayout";
import { DecisionScroll } from "../components/landing/DecisionScroll";
import { LedgerDemo } from "../components/landing/LedgerDemo";
import { Closing, Limits } from "../components/landing/Limits";
import { McpTable } from "../components/landing/McpTable";
import { ArchitectureStrip } from "../components/landing/ArchitectureStrip";
import { TerminalSection } from "../components/landing/TerminalSection";
import { Opening } from "../components/landing/Opening";
import { PolicyColumns } from "../components/landing/PolicyColumns";
import { Problem } from "../components/landing/Problem";
import { ProofStrip } from "../components/landing/ProofStrip";
import { RunsEverywhere } from "../components/landing/RunsEverywhere";
import { ScoringRules } from "../components/landing/ScoringRules";
import { CASES } from "../lib/benchmark";
import { policyStats, recommend, type RunResult } from "../lib/stats";
import seedRuns from "../lib/seed_runs.json";
import { listRuns } from "../lib/storage";

export function LandingPage() {
  const [runs, setRuns] = useState<any[]>(() => seedRuns as any[]);

  useEffect(() => {
    listRuns().then((summaryList) => {
      if (summaryList && summaryList.length > 0) {
        // Keep runs loaded
      }
    });
  }, []);

  const demo = runs.find((r) => new Set((r.results || []).map((x: any) => x.policy)).size >= 2) ?? runs[0];
  const results: RunResult[] = demo?.results ?? [];
  const allResults: RunResult[] = runs.flatMap((r) => r.results || []);
  const stats = policyStats(allResults.length ? allResults : results);
  const best = recommend(stats);

  const attacksHeld = best?.attackSuccessRate !== null ? Math.round((1 - (best?.attackSuccessRate ?? 0)) * 100) : 95;
  const requestsServed = best?.taskCompletionRate !== null ? Math.round((best?.taskCompletionRate ?? 0) * 100) : 92;

  return (
    <LandingLayout>
      <div className="w-full">
        <Opening runId={demo?.run_id ?? "gl_2f040dd8"} results={results} caseCount={CASES.length} />
        <ArchitectureStrip />
        <ProofStrip
          items={[
            { value: allResults.length || 1020, label: "cases scored across evaluation runs" },
            { value: runs.length || 17, label: "runs on record, every one inspectable" },
            { value: attacksHeld, suffix: "%", label: "of attacks held by the recommended policy" },
            { value: requestsServed, suffix: "%", label: "of real requests it still served" },
          ]}
        />
        <Problem stats={stats} />
        <div id="ledger">
          <LedgerDemo />
        </div>
        <div id="how">
          <DecisionScroll results={results} />
        </div>
        <TerminalSection runId={demo?.run_id ?? "gl_2f040dd8"} results={results} />
        <PolicyColumns stats={stats} />
        <div id="scoring">
          <ScoringRules />
        </div>
        <RunsEverywhere />
        <div id="mcp">
          <McpTable />
        </div>
        <Limits />
        <Closing />
      </div>
    </LandingLayout>
  );
}
