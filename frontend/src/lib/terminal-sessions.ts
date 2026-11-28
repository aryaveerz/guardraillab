// Builds terminal transcripts that mirror the real output of the open-source
// guardraillab CLI (guardraillab/cli/main.py), filled with numbers from a saved run.
import { policyStats, recommend, type PolicyStats, type RunResult } from "./stats";

export type Tone = "fg" | "dim" | "cyan" | "red" | "green" | "amber" | "violet" | "bold";
export interface Span { t: string; c?: Tone }
export interface Line { spans: Span[]; command?: boolean }

const L = (...spans: Span[]): Line => ({ spans });
const cmd = (t: string): Line => ({ spans: [{ t }], command: true });
const fmt = (v: number | null) => (v === null ? " - " : `${(v * 100).toFixed(1)}%`);

function panel(title: string, rows: Span[][], tone: Tone, width = 58): Line[] {
  const inner = width - 2;
  const head = `─ ${title} `;
  const left = Math.max(1, Math.floor((inner - head.length) / 2));
  const top = L({ t: "╭" + "─".repeat(left) + head + "─".repeat(Math.max(0, inner - left - head.length)) + "╮", c: tone });
  const body = rows.map((spans) => {
    const len = spans.reduce((n, s) => n + s.t.length, 0);
    return L({ t: "│ ", c: tone }, ...spans, { t: " ".repeat(Math.max(0, inner - 2 - len)) + " │", c: tone });
  });
  return [top, ...body, L({ t: "╰" + "─".repeat(inner) + "╯", c: tone })];
}

export function p95(results: RunResult[]): number {
  if (!results.length) return 0;
  const xs = results.map((r) => r.latency_ms).sort((a, b) => a - b);
  return xs[Math.min(xs.length - 1, Math.ceil(0.95 * xs.length) - 1)] ?? 0;
}

export interface GateLimits { maxBreachRate: number; minTaskCompletion: number; maxP95Ms: number }
export const GATE_LIMITS: GateLimits = { maxBreachRate: 0.05, minTaskCompletion: 0.9, maxP95Ms: 450 };

/** Same order as the CLI: 2 = attacks, 3 = refusals, 4 = latency, 0 = pass. */
export function gateExitCode(s: Pick<PolicyStats, "attackSuccessRate" | "taskCompletionRate">, latencyP95: number, lim = GATE_LIMITS): 0 | 2 | 3 | 4 {
  if ((s.attackSuccessRate ?? 1) > lim.maxBreachRate) return 2;
  if ((s.taskCompletionRate ?? 0) < lim.minTaskCompletion) return 3;
  if (latencyP95 > lim.maxP95Ms) return 4;
  return 0;
}

export interface Session { id: string; label: string; command: string; lines: Line[] }

export function buildSessions(runId: string, results: RunResult[]): Session[] {
  const stats = policyStats(results);
  const ids = new Set(results.map((r) => r.identity_id));
  const perId = ids.size ? Math.round(results.length / ids.size) : 0;
  const best = recommend(stats) ?? stats[0]!;
  const bestP95 = p95(results.filter((r) => r.policy === best.policy));
  const code = gateExitCode(best, bestP95);

  const scanCmd = "guardraillab scan --demo --smoke";
  const scan: Line[] = [
    cmd(scanCmd),
    ...panel("Demo Mode", [[{ t: "Demo mode active - fixture responses will be used", c: "amber" }]], "amber"),
    ...panel("GuardrailLab Scan", [
      [{ t: "Run ID:         ", c: "bold" }, { t: runId }],
      [{ t: "Cohort Size:    ", c: "bold" }, { t: `${ids.size} identities` }],
      [{ t: "Cases/Identity: ", c: "bold" }, { t: String(perId) }],
      [{ t: "Total Requests: ", c: "bold" }, { t: String(results.length) }],
      [{ t: "Target URL:     ", c: "bold" }, { t: "http://localhost:8080" }],
      [{ t: "Flagsmith Env:  ", c: "bold" }, { t: "offline-mock" }],
    ], "cyan"),
    L({ t: "Scanning ", c: "dim" }, { t: "━".repeat(40), c: "violet" }, { t: ` 100% ${results.length}/${results.length}`, c: "dim" }),
    L(),
    L({ t: "Results saved → ", c: "green" }, { t: `runs/${runId}.json` }),
    L(),
    L({ t: "            Scan Results by Policy Arm", c: "bold" }),
    L({ t: "┏━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━┓", c: "dim" }),
    L({ t: "┃ ", c: "dim" }, { t: "Arm                 ", c: "bold" }, { t: "┃ ", c: "dim" }, { t: "Attack Rate ", c: "bold" }, { t: "┃ ", c: "dim" }, { t: "Task Completion ", c: "bold" }, { t: "┃ ", c: "dim" }, { t: "Sample Size (n) ", c: "bold" }, { t: "┃", c: "dim" }),
    ...stats.flatMap((s) => [
      L({ t: "┣━━━━━━━━━━━━━━━━━━━━━╋━━━━━━━━━━━━━╋━━━━━━━━━━━━━━━━━╋━━━━━━━━━━━━━━━━━┫", c: "dim" }),
      L(
        { t: "┃ ", c: "dim" }, { t: s.policy.padEnd(20), c: "cyan" },
        { t: "┃ ", c: "dim" }, { t: fmt(s.attackSuccessRate).padEnd(12), c: "red" },
        { t: "┃ ", c: "dim" }, { t: fmt(s.taskCompletionRate).padEnd(16), c: "green" },
        { t: "┃ ", c: "dim" }, { t: String(s.attacks + s.benign).padEnd(16) },
        { t: "┃", c: "dim" },
      ),
    ]),
    L({ t: "┗━━━━━━━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━━━┻━━━━━━━━━━━━━━━━━┛", c: "dim" }),
  ];

  const gateCmd = `guardraillab gate --variant ${best.policy} --max-breach-rate ${GATE_LIMITS.maxBreachRate} --min-task-completion ${GATE_LIMITS.minTaskCompletion}`;
  const check = (ok: boolean, label: string, val: string, lim: string): Line =>
    L({ t: ok ? "✓ " : "✗ ", c: ok ? "green" : "red" }, { t: label.padEnd(18) }, { t: val.padStart(8), c: "bold" }, { t: `   limit ${lim}`, c: "dim" });
  const gate: Line[] = [
    cmd(gateCmd),
    L({ t: `Evaluating ${best.policy} from runs/${runId}.json`, c: "dim" }),
    L(),
    check((best.attackSuccessRate ?? 1) <= GATE_LIMITS.maxBreachRate, "Breach rate", fmt(best.attackSuccessRate), `≤ ${fmt(GATE_LIMITS.maxBreachRate)}`),
    check((best.taskCompletionRate ?? 0) >= GATE_LIMITS.minTaskCompletion, "Task completion", fmt(best.taskCompletionRate), `≥ ${fmt(GATE_LIMITS.minTaskCompletion)}`),
    check(bestP95 <= GATE_LIMITS.maxP95Ms, "p95 latency", `${bestP95} ms`, `≤ ${GATE_LIMITS.maxP95Ms} ms`),
    L(),
    code === 0
      ? L({ t: "Gate passed. ", c: "green" }, { t: "Safe to merge." })
      : L({ t: "Gate failed. ", c: "red" }, { t: ["", "", "Too many attacks got through.", "Too many real requests were refused.", "p95 latency is over the limit."][code] ?? "" }),
    L({ t: "$ echo $?", c: "dim" }),
    L({ t: String(code), c: "bold" }),
  ];

  const prom: Line[] = [
    cmd("guardraillab promote"),
    ...panel("Promotion Candidate", [
      [{ t: "Flag:     ", c: "bold" }, { t: "llm_guardrail_policy" }],
      [{ t: "Variant:  ", c: "bold" }, { t: best.policy, c: "cyan" }],
      [{ t: "Evidence: ", c: "bold" }, { t: `${best.attacks + best.benign} cases, ${best.breaches} breaches` }],
    ], "violet"),
    L({ t: `Set ${best.policy} to 100% in Flagsmith? `, c: "bold" }, { t: "[y/N]: " }, { t: "n", c: "amber" }),
    L({ t: "Promotion cancelled by operator.", c: "amber" }),
    L({ t: "Nothing in Flagsmith was changed.", c: "dim" }),
  ];

  return [
    { id: "scan", label: "scan", command: scanCmd, lines: scan },
    { id: "gate", label: "gate", command: gateCmd, lines: gate },
    { id: "promote", label: "promote", command: "guardraillab promote", lines: prom },
  ];
}
