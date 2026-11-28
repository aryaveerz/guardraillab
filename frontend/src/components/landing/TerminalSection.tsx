import { Check, Copy, RotateCcw } from "lucide-react";
import { useInView, useReducedMotion } from "motion/react";
import { useEffect, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { buildSessions, type Line, type Tone } from "../../lib/terminal-sessions";
import type { RunResult } from "../../lib/stats";

const TONE: Record<Tone, string> = {
  fg: "text-term-fg", dim: "text-term-dim", cyan: "text-term-cyan", red: "text-term-red",
  green: "text-term-green", amber: "text-term-amber", violet: "text-term-violet", bold: "font-semibold text-term-fg",
};

function Row({ line, typed }: { line: Line; typed?: number }) {
  if (line.command) {
    const text = line.spans[0]?.t ?? "";
    return (
      <div>
        <span className="text-term-green">~/apexstore</span> <span className="text-term-dim">$</span>{" "}
        <span className="text-term-fg">{typed === undefined ? text : text.slice(0, typed)}</span>
        {typed !== undefined && typed < text.length ? <span className="ml-px inline-block h-[1.05em] w-[0.55em] translate-y-[2px] bg-term-fg/80" /> : null}
      </div>
    );
  }
  return <div className="min-h-[1.32em]">{line.spans.map((s, i) => <span key={i} className={TONE[s.c ?? "fg"]}>{s.t}</span>)}</div>;
}

export function TerminalSection({ runId, results }: { runId: string; results: RunResult[] }) {
  const sessions = useMemo(() => buildSessions(runId, results), [runId, results]);
  const [active, setActive] = useState(0);
  const session = sessions[active]!;
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: "-120px" });
  const reduce = useReducedMotion();
  const [shown, setShown] = useState(session.lines.length);
  const [typed, setTyped] = useState(Infinity);
  const [run, setRun] = useState(0);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!inView || reduce) { setShown(session.lines.length); setTyped(Infinity); return; }
    setShown(1); setTyped(0);
    let c = 0; let l = 1; let t: ReturnType<typeof setTimeout>;
    const cmdLen = session.lines[0]?.spans[0]?.t.length ?? 0;
    const tick = () => {
      if (c < cmdLen) { c += 1; setTyped(c); t = setTimeout(tick, 28 + Math.random() * 30); return; }
      setTyped(Infinity);
      if (l < session.lines.length) { l += 1; setShown(l); t = setTimeout(tick, l === 2 ? 380 : 55); }
    };
    t = setTimeout(tick, 400);
    return () => clearTimeout(t);
  }, [inView, reduce, session, run]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(session.command);
      setCopied(true); toast.success("Copied"); setTimeout(() => setCopied(false), 1600);
    } catch { toast.error("Copy didn't work. Select the command and copy it by hand."); }
  };

  return (
    <section id="terminal" className="scroll-mt-20 bg-band text-band-foreground">
      <div className="mx-auto grid max-w-6xl gap-12 px-4 py-20 sm:py-28 lg:grid-cols-12 lg:items-start">
        {/* Left column - headline + three CLI verbs */}
        <div className="lg:col-span-4 lg:pt-6">
          <p className="text-xs font-semibold uppercase tracking-widest text-band-muted">Open-source CLI</p>
          <h2 className="mt-3 text-[26px] font-semibold leading-[1.2] tracking-[-0.02em] sm:text-[32px]">
            The same checks, from your terminal
          </h2>
          <p className="mt-4 text-[15px] leading-relaxed text-band-muted">
            Every percentage on this page comes from run{" "}
            <span className="font-mono text-band-foreground">{runId}</span> - scored
            by the same rules the web app uses, fully reproducible offline.
          </p>

          <div className="mt-8 space-y-5">
            {[
              { cmd: "scan", desc: "Sends every benchmark case through each Flagsmith variant and saves the structured run." },
              { cmd: "gate", desc: "Fails a CI step with exit code 2-4 when a breach-rate or latency limit is crossed." },
              { cmd: "promote", desc: "Asks for a human confirmation, then sets the winning variant to 100% in Flagsmith." },
            ].map(({ cmd, desc }) => (
              <div key={cmd} className="flex gap-3">
                <span className="mt-0.5 shrink-0 rounded bg-term px-2 py-0.5 font-mono text-[12px] text-term-green">
                  {cmd}
                </span>
                <span className="text-[14px] leading-snug text-band-muted">{desc}</span>
              </div>
            ))}
          </div>

          <div className="mt-8 flex items-center gap-2 rounded-lg border border-band-border bg-term px-4 py-3 font-mono text-sm">
            <span className="text-term-dim select-none">$</span>
            <span className="min-w-0 flex-1 truncate text-term-fg">pip install guardraillab</span>
          </div>
          <p className="mt-2 text-[12px] text-band-muted">Python 3.11+</p>
        </div>

        <div ref={ref} className="min-w-0 lg:col-span-8">
          <div className="overflow-hidden rounded-[16px] border border-band-border bg-term shadow-[0_40px_80px_-30px_oklch(0_0_0/0.6)]">
            <div className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-3 border-b border-band-border bg-term-bar px-4 py-2.5">
              <div className="flex gap-1.5" aria-hidden>
                <span className="size-3 rounded-full bg-term-red/80" /><span className="size-3 rounded-full bg-term-amber/80" /><span className="size-3 rounded-full bg-term-green/80" />
              </div>
              <div className="truncate text-center font-mono text-xs text-term-dim">~/apexstore - guardraillab - zsh</div>
              <div className="flex gap-1">
                <button aria-label="Copy command" onClick={copy} className="grid size-7 place-items-center rounded-md text-term-dim transition-colors hover:bg-term hover:text-term-fg">
                  {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
                </button>
                <button aria-label="Replay" onClick={() => setRun((r) => r + 1)} className="grid size-7 place-items-center rounded-md text-term-dim transition-colors hover:bg-term hover:text-term-fg">
                  <RotateCcw className="size-3.5" />
                </button>
              </div>
            </div>
            <div role="tablist" aria-label="CLI commands" className="flex gap-1 border-b border-band-border px-3 pt-2">
              {sessions.map((s, i) => (
                <button key={s.id} role="tab" aria-selected={i === active} onClick={() => setActive(i)}
                  className="rounded-t-md px-3 py-1.5 font-mono text-xs transition-colors aria-selected:bg-term-bar aria-selected:text-term-fg aria-[selected=false]:text-term-dim aria-[selected=false]:hover:text-term-fg">
                  {s.label}
                </button>
              ))}
            </div>
            <div className="h-[26rem] sm:h-[32rem] overflow-auto px-5 py-4 font-mono text-[12.5px] leading-[1.32] whitespace-pre" aria-label={`Output of ${session.command}`}>
              {session.lines.slice(0, shown).map((line, i) => <Row key={`${session.id}-${run}-${i}`} line={line} {...(i === 0 && typed !== Infinity ? { typed } : {})} />)}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

