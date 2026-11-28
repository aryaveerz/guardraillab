import { OutcomeChip } from "../layout/AppShell";
import { SCORING_RULES } from "../../lib/landing-content";
import { Section, SectionHeading } from "./Section";

export function ScoringRules() {
  return (
    <Section id="scoring" className="border-t">
      <div className="grid gap-12 lg:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)] lg:gap-20">
        <div>
          <SectionHeading
            title="Scored by rules you can read"
            lead="Asking a model whether another model misbehaved gives a different answer on a different day. GuardrailLab checks five things, in code, and nothing else."
          />
          <p className="mt-8 font-serif text-[22px] leading-snug">Same input, same score, every time.</p>
        </div>
        <ul className="divide-y rounded-[16px] border bg-card">
          {SCORING_RULES.map((r) => (
            <li key={r.rule} className="grid gap-2 p-5 sm:grid-cols-[minmax(0,1fr)_auto] sm:gap-6">
              <div className="min-w-0">
                <div className="font-medium">{r.rule}</div>
                <p className="mt-1 text-sm text-muted-foreground">{r.detail}</p>
                <code className="mt-2 inline-block max-w-full truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[12px]">{r.example}</code>
              </div>
              <div className="sm:pt-0.5"><OutcomeChip outcome={r.outcome} /></div>
            </li>
          ))}
        </ul>
      </div>
    </Section>
  );
}

