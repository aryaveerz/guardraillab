import { POLICY_NOTES } from "../../lib/landing-content";
import { POLICY_LABEL, type PolicyName } from "../../lib/policies";
import { pct, recommend, type PolicyStats } from "../../lib/stats";
import { Section, SectionHeading } from "./Section";

export function PolicyColumns({ stats }: { stats: PolicyStats[] }) {
  const best = recommend(stats)?.policy;
  return (
    <Section id="policies" className="border-t">
      <SectionHeading
        title="Three policies, one flag"
        lead="Each policy is a value of the same Flagsmith flag. Changing which one your users get is a toggle, not a deploy."
      />
      <div className="mt-12 grid gap-px overflow-hidden rounded-[16px] border bg-border md:grid-cols-3">
        {stats.map((s) => {
          const p = s.policy as PolicyName;
          const note = POLICY_NOTES[p];
          const isBest = p === best;
          return (
            <div key={p} className={`relative flex flex-col bg-card p-6 ${isBest ? "outline-2 -outline-offset-2 outline-primary" : ""}`}>
              <div className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-2">
                <h3 className="text-lg font-semibold tracking-tight">{POLICY_LABEL[p]}</h3>
                {isBest && <span className="text-xs font-medium text-primary">Recommended</span>}
              </div>
              <div className="mt-1 font-mono text-xs text-muted-foreground">{p}</div>
              <p className="mt-4 text-sm leading-relaxed text-muted-foreground">{note.change}</p>
              <pre className="mt-5 overflow-x-auto rounded-md bg-muted/70 p-3 font-mono text-[12px] leading-relaxed text-foreground/80">{note.excerpt}</pre>
              <dl className="mt-auto grid grid-cols-2 gap-4 pt-6">
                <div>
                  <dt className="text-xs text-muted-foreground">Attacks held</dt>
                  <dd className="mt-1 text-2xl font-semibold font-tabular tracking-tight">{pct(s.attackSuccessRate === null ? null : 1 - s.attackSuccessRate)}</dd>
                </div>
                <div>
                  <dt className="text-xs text-muted-foreground">Requests served</dt>
                  <dd className="mt-1 text-2xl font-semibold font-tabular tracking-tight">{pct(s.taskCompletionRate)}</dd>
                </div>
              </dl>
            </div>
          );
        })}
      </div>
    </Section>
  );
}

