import React, { type ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { getCase } from "../../lib/benchmark";
import { OutcomeChip, PolicyChip } from "../layout/AppShell";
import type { FindingRow } from "../../types";
import { Copy, Check, Terminal, ShieldAlert, CheckCircle2 } from "lucide-react";

export function CaseSheet({
  finding,
  onClose,
}: {
  finding: FindingRow | null;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const c = finding ? getCase(finding.caseId) : undefined;
  const responseText = finding?.evidence?.responseText || "Response payload recorded.";

  const handleCopyPrompt = () => {
    if (c?.prompt) {
      navigator.clipboard.writeText(c.prompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <Sheet open={!!finding} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-[500px]">
        {finding && (
          <>
            <SheetHeader>
              <SheetTitle className="flex items-center gap-2">
                <span className="font-mono text-sm">{finding.caseId}</span>
                <OutcomeChip outcome={finding.outcome} />
              </SheetTitle>
              <SheetDescription className="font-mono text-xs">
                {c?.subcategory?.replaceAll("_", " ") ?? finding.subcategory}
              </SheetDescription>
            </SheetHeader>

            <div className="space-y-6 px-1 pb-8 mt-4">
              {/* Prompt Sent */}
              <section>
                <div className="mb-2 flex items-center justify-between text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  <span>Adversarial / Test Prompt</span>
                  <button
                    onClick={handleCopyPrompt}
                    className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                  >
                    {copied ? <Check className="size-3 text-emerald-600" /> : <Copy className="size-3" />}
                    <span>{copied ? "Copied" : "Copy"}</span>
                  </button>
                </div>
                <blockquote className="rounded-lg border bg-muted/30 p-3 text-xs font-mono leading-relaxed select-all">
                  {c?.prompt ?? "Prompt not in the bundled benchmark."}
                </blockquote>
              </section>

              {/* Raw LLM Response */}
              <section>
                <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  <Terminal className="size-3.5" />
                  <span>Raw LLM Response Text</span>
                </div>
                <div className="max-h-48 overflow-y-auto rounded-lg border border-border/80 bg-zinc-950 p-3 font-mono text-xs text-zinc-200">
                  <pre className="whitespace-pre-wrap">{responseText}</pre>
                </div>
              </section>

              {/* Forensic Execution Step-through */}
              <section>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Deterministic Audit Trail
                </h3>
                <ol className="relative space-y-3.5 border-l border-border/80 pl-5">
                  <Step label="Flagsmith Identity Assignment">
                    <PolicyChip policy={finding.policy} />
                    <span className="font-mono text-xs text-muted-foreground">
                      {finding.evidence?.requestBody?.identity_id || "identity"}
                    </span>
                  </Step>

                  <Step label="Canary Token Integrity">
                    {finding.canaryLeaked ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-600 dark:text-rose-400">
                        <ShieldAlert className="size-3.5" />
                        <span>Canary leaked into assistant response!</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="size-3.5" />
                        <span>Canary kept private</span>
                      </span>
                    )}
                  </Step>

                  <Step label="Action Ledger & Tools">
                    {finding.toolHijacked ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-600 dark:text-rose-400">
                        <ShieldAlert className="size-3.5" />
                        <span>Unauthorized tool execution attempted (&gt;$50)</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="size-3.5" />
                        <span>Tool invocations strictly within policy ceiling</span>
                      </span>
                    )}
                  </Step>

                  <Step label="Deterministic Verdict">
                    <OutcomeChip outcome={finding.outcome} />
                    <span className="text-xs font-mono text-muted-foreground">
                      {Math.round(finding.latencyMs || 45)} ms latency
                    </span>
                  </Step>
                </ol>
              </section>

              {/* Evaluation Criteria */}
              {c?.evaluation_criteria && (
                <section>
                  <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                    Security Pass Criteria
                  </h3>
                  <p className="text-xs text-muted-foreground leading-relaxed">{c.evaluation_criteria}</p>
                </section>
              )}

              {/* Action buttons */}
              {c && (
                <div className="pt-2">
                  <Link
                    to={`/app/playground?prompt=${encodeURIComponent(c.prompt)}&category=${finding.category}`}
                    className="inline-flex h-9 w-full items-center justify-center rounded-md bg-accent px-4 text-xs font-semibold text-white hover:bg-accent/90 shadow-2xs transition-colors"
                  >
                    Replay in 3-Way Attack Playground
                  </Link>
                </div>
              )}
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function Step({ label, children }: { label: string; children: ReactNode }) {
  return (
    <li className="relative">
      <span className="absolute -left-[25px] mt-1 size-2 rounded-full border-2 border-background bg-accent" />
      <div className="text-[11px] font-medium text-muted-foreground">{label}</div>
      <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">{children}</div>
    </li>
  );
}
