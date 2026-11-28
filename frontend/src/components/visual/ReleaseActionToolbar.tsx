import React, { useState } from "react";
import { ArrowUpRight, RotateCcw, Download, FileCode, CheckCircle2, Loader2, AlertCircle, Info } from "lucide-react";
import { promoteToFlagsmith, emergencyRollback } from "../../lib/flagsmith";
import { downloadEvidenceBundle, generateRunManifest } from "../../lib/evidence";
import { downloadSarifFile } from "../../lib/sarif";
import type { ScanRun } from "../../types";

interface ReleaseActionToolbarProps {
  run: ScanRun;
  onRefresh?: () => void;
}

export function ReleaseActionToolbar({ run, onRefresh }: ReleaseActionToolbarProps) {
  const [loadingPromote, setLoadingPromote] = useState(false);
  const [loadingRollback, setLoadingRollback] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{ text: string; error?: boolean } | null>(null);

  const verdict = run.bayesianResult?.verdict;
  const winProb = run.bayesianResult?.primaryMetric.winProbability ?? 0;
  const isShipReady = verdict === "RECOMMEND_SHIP_HARDENED" && winProb >= 0.95;

  const handlePromote = async () => {
    if (!window.confirm("Promote 'hardened' policy to 100% in Flagsmith? This will finalize the experiment.")) {
      return;
    }
    setLoadingPromote(true);
    setStatusMessage(null);
    try {
      const res = await promoteToFlagsmith(run.runId, "hardened");
      setStatusMessage({ text: res.message, error: !res.success });
      if (onRefresh) onRefresh();
    } catch (e: any) {
      setStatusMessage({ text: e.message || "Failed to promote policy", error: true });
    } finally {
      setLoadingPromote(false);
    }
  };

  const handleRollback = async () => {
    if (!window.confirm("Perform Emergency Rollback? This will immediately revert 'llm_guardrail_policy' to 100% 'baseline'.")) {
      return;
    }
    setLoadingRollback(true);
    setStatusMessage(null);
    try {
      const res = await emergencyRollback(run.runId);
      setStatusMessage({ text: res.message, error: !res.success });
      if (onRefresh) onRefresh();
    } catch (e: any) {
      setStatusMessage({ text: e.message || "Failed to rollback policy", error: true });
    } finally {
      setLoadingRollback(false);
    }
  };

  const handleDownloadEvidence = async () => {
    const manifest = await generateRunManifest(run);
    downloadEvidenceBundle(run, manifest);
  };

  const handleDownloadSarif = () => {
    downloadSarifFile(run);
  };

  return (
    <div className="space-y-3">
      {/* Honest info banner about what Promote and Rollback do */}
      <div className="flex items-start gap-2.5 rounded-lg border border-blue-200 bg-blue-50 dark:border-blue-900 dark:bg-blue-950/40 px-4 py-3 text-xs text-blue-800 dark:text-blue-300">
        <Info className="size-3.5 mt-0.5 shrink-0" />
        <span>
          <strong>Promote</strong> calls the Flagsmith Management API to update{" "}
          <code className="font-mono">llm_guardrail_policy</code> to 100% {" "}
          <code className="font-mono">hardened</code> and seals this run's evidence bundle as the authorization receipt.{" "}
          <strong>Emergency Rollback</strong> reverts the flag to 100%{" "}
          <code className="font-mono">baseline</code> immediately.{" "}
          Without a <code className="font-mono">FLAGSMITH_MANAGEMENT_API_KEY</code> in your environment the action is logged locally only - no flag is changed in Flagsmith Cloud.
        </span>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card p-4 shadow-2xs">
        <div className="flex items-center gap-2">
          {/* Promote Button */}
          <button
            onClick={handlePromote}
            disabled={!isShipReady || loadingPromote}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-xs font-semibold shadow-2xs transition-all ${
              isShipReady
                ? "bg-emerald-600 text-white hover:bg-emerald-700"
                : "bg-muted text-muted-foreground cursor-not-allowed opacity-60"
            }`}
            title={isShipReady ? "Promote hardened policy to 100% rollout in Flagsmith" : "Requires RECOMMEND_SHIP_HARDENED and ≥95% win probability"}
          >
            {loadingPromote ? <Loader2 className="size-3.5 animate-spin" /> : <ArrowUpRight className="size-3.5" />}
            <span>Promote in Flagsmith</span>
          </button>

          {/* Rollback Button */}
          <button
            onClick={handleRollback}
            disabled={loadingRollback}
            className="inline-flex items-center gap-1.5 rounded-md border border-rose-300 dark:border-rose-900 bg-rose-50 dark:bg-rose-950/40 px-3 py-2 text-xs font-medium text-rose-700 dark:text-rose-400 hover:bg-rose-100 transition-colors"
            title="Emergency circuit breaker: revert to baseline immediately"
          >
            {loadingRollback ? <Loader2 className="size-3.5 animate-spin" /> : <RotateCcw className="size-3.5" />}
            <span>Emergency Rollback</span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          {/* Evidence Export */}
          <button
            onClick={handleDownloadEvidence}
            className="inline-flex items-center gap-1.5 rounded-md border border-input bg-card px-3 py-2 text-xs font-medium text-foreground hover:bg-muted transition-colors shadow-2xs"
            title="Export RFC 8785 sealed cryptographic evidence bundle"
          >
            <Download className="size-3.5 text-muted-foreground" />
            <span>Evidence Bundle (JSON)</span>
          </button>

          {/* SARIF Export */}
          <button
            onClick={handleDownloadSarif}
            className="inline-flex items-center gap-1.5 rounded-md border border-input bg-card px-3 py-2 text-xs font-medium text-foreground hover:bg-muted transition-colors shadow-2xs"
            title="Download OASIS SARIF v2.1.0 for GitHub Code Scanning"
          >
            <FileCode className="size-3.5 text-muted-foreground" />
            <span>SARIF Report</span>
          </button>
        </div>
      </div>

      {statusMessage && (
        <div
          className={`flex items-center gap-2 rounded-md p-3 text-xs ${
            statusMessage.error
              ? "bg-rose-500/10 text-rose-700 border border-rose-500/20 dark:text-rose-400"
              : "bg-emerald-500/10 text-emerald-700 border border-emerald-500/20 dark:text-emerald-400"
          }`}
        >
          {statusMessage.error ? <AlertCircle className="size-4 shrink-0" /> : <CheckCircle2 className="size-4 shrink-0" />}
          <span>{statusMessage.text}</span>
        </div>
      )}
    </div>
  );
}
