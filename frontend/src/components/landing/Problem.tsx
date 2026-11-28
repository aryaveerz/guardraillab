import { POLICY_LABEL, type PolicyName } from "../../lib/policies";
import type { PolicyStats } from "../../lib/stats";
import { Section } from "./Section";

export function Problem({ stats }: { stats: PolicyStats[] }) {
  return (
    <Section id="why">
      <div className="grid gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:gap-20">
        <div>
          <h2 className="text-[28px] font-semibold leading-[1.15] tracking-[-0.02em] sm:text-[34px]">Every guardrail change is a trade.</h2>
          <div className="mt-6 space-y-5 font-serif text-[19px] leading-[1.6] text-foreground/90">
            <p>A support bot leaks its system prompt to a clever message. The team adds stricter rules, the leak stops, and everyone moves on.</p>
            <p>Two weeks later, refunds are down. The new prompt is refusing honest customers who mention money, and nobody noticed because nobody measured it.</p>
            <p className="text-muted-foreground">GuardrailLab measures both sides of that trade before the change reaches anyone.</p>
          </div>
        </div>
        <div className="self-end">
          <p className="mb-4 text-sm text-muted-foreground">Across every saved run, per policy:</p>
          <div className="overflow-hidden rounded-[10px] border bg-card">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="px-4 py-3 font-medium">Policy</th>
                  <th className="px-4 py-3 text-right font-medium">Attacks that got through</th>
                  <th className="px-4 py-3 text-right font-medium">Real requests refused</th>
                </tr>
              </thead>
              <tbody>
                {stats.map((s) => (
                  <tr key={s.policy} className="border-b last:border-0">
                    <td className="px-4 py-3.5 font-medium">{POLICY_LABEL[s.policy as PolicyName]}</td>
                    <td className={`px-4 py-3.5 text-right font-tabular ${s.breaches > 0 ? "text-danger" : ""}`}>
                      {s.breaches} <span className="text-muted-foreground">of {s.attacks}</span>
                    </td>
                    <td className={`px-4 py-3.5 text-right font-tabular ${s.benign - s.completed > 0 ? "text-foreground" : ""}`}>
                      {s.benign - s.completed} <span className="text-muted-foreground">of {s.benign}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-muted-foreground">Counts come straight from the stored runs, so they change as you run more scans.</p>
        </div>
      </div>
    </Section>
  );
}

