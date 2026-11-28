import { Link } from "react-router-dom";
import { ListChecks, Pause, Play, RotateCcw, ToggleRight, Waypoints } from "lucide-react";
import { REPO_URL } from "../../lib/landing-content";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useEffect, useMemo, useState } from "react";
import { OutcomeChip, PolicyChip } from "../layout/AppShell";
import { PlotLegend, TradeoffPlot } from "../visual/TradeoffPlot";
import { getCase } from "../../lib/benchmark";
import { POLICY_LABEL } from "../../lib/policies";
import { plotPoints, policyStats, verdictSentence, type RunResult } from "../../lib/stats";

export function Opening({ runId, results, caseCount }: { runId: string; results: RunResult[]; caseCount: number }) {
  const reduce = useReducedMotion();
  const [step, setStep] = useState(results.length);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    setStep(0);
    setPlaying(true);
  }, [results.length]);

  useEffect(() => {
    if (!playing) return;
    if (step >= results.length) return setPlaying(false);
    const t = setTimeout(() => setStep((s) => s + 1), 600);
    return () => clearTimeout(t);
  }, [playing, step, results.length]);

  const shown = useMemo(() => results.slice(0, step), [results, step]);
  const stats = policyStats(shown);
  const feed = shown.slice(-3).reverse();
  const done = step >= results.length;
  const toggle = () => (done ? (setStep(0), setPlaying(true)) : setPlaying((p) => !p));

  return (
    <section className="relative overflow-hidden border-b">
      <div aria-hidden className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,var(--border)_1px,transparent_1px),linear-gradient(to_bottom,var(--border)_1px,transparent_1px)] bg-[size:56px_56px] opacity-40 [mask-image:radial-gradient(ellipse_at_70%_30%,black,transparent_70%)]" />
      <div className="relative mx-auto grid max-w-6xl items-center gap-12 px-4 pb-16 pt-12 sm:pt-16 lg:grid-cols-12 lg:gap-14 lg:pb-20">
        <div className="lg:col-span-7">
          <a href={REPO_URL} target="_blank" rel="noreferrer" className="inline-flex items-center gap-2 rounded-full border bg-card px-3 py-1 text-[13px] text-muted-foreground transition-colors hover:text-foreground">
            <span className="size-1.5 rounded-full bg-emerald-500" />Continuous AI Guardrail Release Workbench
          </a>
          <h1 className="mt-6 text-[38px] font-semibold leading-[1.02] tracking-[-0.03em] sm:text-[60px]">
            Stricter guardrails shouldn't be a guess.
          </h1>
          <p className="mt-6 max-w-[38rem] text-[18px] leading-relaxed text-muted-foreground">
            GuardrailLab is a release workbench for teams running AI agents on customer data. Before you roll out a tighter prompt, it sends real attacks and real customer requests through every policy variant, records every tool call the agent tries, and tells you which variant stops the attacks without turning customers away.
          </p>
          <ul className="mt-8 grid gap-4 sm:grid-cols-3">
            {PROOF.map(({ icon: Icon, title, body }) => (
              <li key={title} className="min-w-0">
                <Icon className="size-4 text-primary" aria-hidden />
                <div className="mt-2 text-sm font-medium">{title}</div>
                <p className="mt-1 text-[13px] leading-snug text-muted-foreground">{body}</p>
              </li>
            ))}
          </ul>
          <div className="mt-9 flex flex-wrap items-center gap-3">
            <Link to="/scan" className="inline-flex h-11 items-center rounded-md bg-primary px-5 text-sm font-medium text-primary-foreground shadow-sm transition-colors hover:bg-primary/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">
              Run a scan
            </Link>
            <Link to="/playground" className="inline-flex h-11 items-center rounded-md border bg-card px-5 text-sm font-medium transition-colors hover:bg-muted focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">
              Try one prompt
            </Link>
            <a href="#terminal" className="inline-flex h-11 items-center gap-2 rounded-md px-3 font-mono text-[13px] text-muted-foreground transition-colors hover:text-foreground">
              <span className="text-foreground/40">$</span>pip install guardraillab
            </a>
          </div>
          <p className="mt-6 text-sm text-muted-foreground">
            {caseCount} benchmark cases. Each policy is a Flagsmith variant. Scored by fixed rules, never by a model.
          </p>
        </div>

        <div className="min-w-0 rounded-[16px] border bg-card p-4 shadow-[var(--shadow-panel)] sm:p-5 lg:col-span-5">
          <div className="mb-3 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
            <div className="min-w-0">
              <div className="truncate text-sm font-medium">
                Replaying run <span className="font-mono">{runId}</span>
              </div>
              <div className="font-tabular text-xs text-muted-foreground">
                {step} of {results.length} cases scored
              </div>
            </div>
            <div className="flex shrink-0 gap-1">
              <button aria-label={playing ? "Pause replay" : "Play replay"} onClick={toggle} className="grid size-8 place-items-center rounded-md border transition-colors hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring">
                {playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}
              </button>
              <button aria-label="Restart replay" onClick={() => { setStep(0); setPlaying(true); }} className="grid size-8 place-items-center rounded-md border transition-colors hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring">
                <RotateCcw className="size-3.5" />
              </button>
            </div>
          </div>
          <div className="h-1 overflow-hidden rounded-full bg-muted">
            <div className="h-full rounded-full bg-primary transition-[width] duration-150" style={{ width: `${results.length ? (step / results.length) * 100 : 0}%` }} />
          </div>
          <div className="mt-3">
            <TradeoffPlot points={plotPoints(stats)} />
          </div>
          <div className="mt-1">
            <PlotLegend />
          </div>
          <ul className="mt-4 h-[5.25rem] space-y-1.5 overflow-hidden border-t pt-4" aria-live="off">
            {feed.map((r, i) => (
              <li key={`${r.identity_id}-${r.case_id}-${step - i}`} className="grid grid-cols-[3.75rem_minmax(0,1fr)_auto] items-center gap-3 text-sm animate-rise sm:grid-cols-[3.75rem_minmax(0,1fr)_auto_auto]">
                <span className="font-mono text-xs text-muted-foreground">{r.case_id}</span>
                <span className="truncate text-muted-foreground">{getCase(r.case_id)?.prompt}</span>
                <span className="hidden sm:inline-flex"><PolicyChip policy={r.policy} /></span>
                <OutcomeChip outcome={r.outcome} />
              </li>
            ))}
          </ul>
          <div className="mt-4 min-h-[3.5rem] border-t pt-4">
            <AnimatePresence mode="wait">
              {done ? (
                <motion.p key="v" initial={reduce ? false : { opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.5 }} className="font-serif text-[18px] leading-snug">
                  {verdictSentence(stats, (p) => POLICY_LABEL[p])}
                </motion.p>
              ) : (
                <motion.p key="w" exit={{ opacity: 0 }} className="text-sm text-muted-foreground">
                  The verdict appears once every case is scored.
                </motion.p>
              )}
            </AnimatePresence>
          </div>
        </div>
      </div>
    </section>
  );
}

const PROOF = [
  { icon: ListChecks, title: "Attacks and real asks", body: "40 attacks and 40 genuine support requests, run against every variant." },
  { icon: Waypoints, title: "Every tool call recorded", body: "Refunds, lookups and tickets are logged, not just the reply text." },
  { icon: ToggleRight, title: "Flagsmith decides", body: "Who gets which policy comes from one flag, and fails closed to hardened." },
];

