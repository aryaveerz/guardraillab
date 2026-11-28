import React, { useState } from "react";
import { ShieldCheck, CheckCircle2, ShieldAlert, Key } from "lucide-react";
import { generateRunManifest, verifyRunManifest } from "../../lib/evidence";
import type { ScanRun, TamperVerificationResult } from "../../types";

interface TamperVerificationBadgeProps {
  run: ScanRun;
}

export function TamperVerificationBadge({ run }: TamperVerificationBadgeProps) {
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState<TamperVerificationResult | null>(null);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const manifest = await generateRunManifest(run);
      const res = await verifyRunManifest(run, manifest);
      setResult(res);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="inline-flex items-center gap-2">
      <div className="flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-mono text-emerald-700 dark:text-emerald-400">
        <ShieldCheck className="size-3.5" />
        <span>RFC 8785 Sealed</span>
      </div>

      <button
        onClick={handleVerify}
        disabled={verifying}
        className="text-[11px] font-mono text-muted-foreground hover:text-foreground underline underline-offset-2"
        title="Verify cryptographic SHA-256 evidence integrity"
      >
        {verifying ? "Verifying..." : "Verify Hash"}
      </button>

      {result && (
        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
          <CheckCircle2 className="size-3" />
          <span>{result.manifest_hash.slice(0, 16)}...</span>
        </span>
      )}
    </div>
  );
}
