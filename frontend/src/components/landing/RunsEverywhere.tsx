import { Link } from "react-router-dom";
import { useState, type ReactNode } from "react";
import { EXIT_CODES, SNIPPETS } from "../../lib/landing-content";
import { CodeBlock } from "./CodeBlock";
import { Section, SectionHeading } from "./Section";

const TABS = [
  { id: "web", label: "Web app" },
  { id: "ci", label: "CI gate" },
  { id: "mcp", label: "AI editors" },
  { id: "api", label: "HTTP API" },
] as const;
type Tab = (typeof TABS)[number]["id"];

export function RunsEverywhere() {
  const [tab, setTab] = useState<Tab>("web");
  return (
    <Section id="where" className="border-t">
      <SectionHeading
        title="Use it where you already work"
        lead="This web app is the quickest way in. The same engine ships as an open-source Python package for your terminal, your CI and your AI editor."
      />
      <div className="mt-10 rounded-[16px] border bg-card shadow-[var(--shadow-panel)]">
        <div role="tablist" aria-label="Ways to run GuardrailLab" className="flex overflow-x-auto border-b px-2">
          {TABS.map((t) => (
            <button
              key={t.id}
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={tab === t.id}
              aria-controls={`panel-${t.id}`}
              onClick={() => setTab(t.id)}
              className="relative whitespace-nowrap px-4 py-3.5 text-sm transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring aria-selected:text-foreground aria-[selected=false]:text-muted-foreground aria-[selected=false]:hover:text-foreground"
            >
              {t.label}
              <span aria-hidden className={`absolute inset-x-3 -bottom-px h-0.5 origin-center rounded-full bg-primary transition-transform duration-200 ${tab === t.id ? "scale-x-100" : "scale-x-0"}`} />
            </button>
          ))}
        </div>
        <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="grid gap-8 p-5 sm:p-8 lg:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)]">
          <Panel tab={tab} />
        </div>
      </div>
    </Section>
  );
}

function Side({ title, body, children }: { title: string; body: string; children?: ReactNode }) {
  return (
    <div>
      <h3 className="text-lg font-semibold tracking-tight">{title}</h3>
      <p className="mt-2 leading-relaxed text-muted-foreground">{body}</p>
      {children}
    </div>
  );
}

const PKG = <p className="mt-4 text-xs text-muted-foreground">In the open-source package. Runs on your machine with Python 3.11+.</p>;

function Panel({ tab }: { tab: Tab }) {
  if (tab === "web")
    return (
      <>
        <Side title="Scan, probe and compare in the browser" body="Pick cases, watch them land on the plot live, read the verdict, then open any case to see its full ledger. Nothing to install.">
          <div className="mt-6 flex flex-wrap gap-3">
            <Link to="/scan" className="inline-flex h-10 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90">Set up a scan</Link>
            <Link to="/history" className="inline-flex h-10 items-center rounded-md border px-4 text-sm font-medium transition-colors hover:bg-muted">See past runs</Link>
          </div>
        </Side>
        <ul className="divide-y rounded-lg border text-sm">
          {[
            ["New scan", "Choose cases and cohort size, see the Flagsmith split before you start."],
            ["Live run", "Results stream in three at a time, with a stop button and a breach count."],
            ["Verdict", "A one-line recommendation, a per-policy table and findings by attack type."],
            ["Probe", "One prompt, all three policies, side by side."],
            ["History", "Every run, with a trend of attack success over time."],
          ].map(([a, b]) => (
            <li key={a} className="grid gap-1 px-4 py-3 sm:grid-cols-[7rem_minmax(0,1fr)] sm:gap-4">
              <span className="font-medium">{a}</span>
              <span className="text-muted-foreground">{b}</span>
            </li>
          ))}
        </ul>
      </>
    );
  if (tab === "ci")
    return (
      <>
        <Side title="Block a pull request that weakens a guardrail" body="Set limits for attacks, refusals and latency. The gate exits with a code your pipeline understands.">
          <table className="mt-6 w-full text-sm">
            <tbody>
              {EXIT_CODES.map((e) => (
                <tr key={e.code} className="border-b last:border-0">
                  <td className="w-12 py-2 font-mono">{e.code}</td>
                  <td className="py-2 text-muted-foreground">{e.meaning}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {PKG}
        </Side>
        <CodeBlock label="GitHub Actions" code={SNIPPETS.ci} />
      </>
    );
  if (tab === "mcp")
    return (
      <>
        <Side title="Ask your editor about your guardrails" body="An MCP server lets Cursor, Claude Desktop or VS Code probe prompts, read ledgers and check the release gate while you code. It also speaks HTTP for remote setups.">{PKG}</Side>
        <CodeBlock label=".cursor/mcp.json" code={SNIPPETS.mcp} />
      </>
    );
  return (
    <>
      <Side title="Call the demo agent directly" body="ShopGuard's endpoints are live in this app, with the same contract as the original service. Set a token and every chat request must carry it." />
      <CodeBlock label="Terminal" code={SNIPPETS.api} />
    </>
  );
}


