const STEPS = [
  { name: "Your AI app", note: "ShopGuard support agent, 3 real tools" },
  { name: "Flagsmith variant", note: "llm_guardrail_policy picks the policy" },
  { name: "80 test cases", note: "40 attacks, 40 genuine requests" },
  { name: "Rule-based scoring", note: "Canary, refund cap, ledger checks" },
  { name: "Release verdict", note: "Which variant to ship, and why" },
];

export function ArchitectureStrip() {
  return (
    <div className="border-b bg-card">
      <ol aria-label="How a request moves through GuardrailLab" className="mx-auto grid max-w-6xl grid-cols-1 gap-px px-4 py-8 sm:grid-cols-5">
        {STEPS.map((s, i) => (
          <li key={s.name} className="relative min-w-0 py-2 sm:pr-6">
            <div className="flex items-center gap-2">
              <span className={`size-2 shrink-0 rounded-full ${i === 1 ? "bg-flag" : i === 4 ? "bg-primary" : "bg-foreground/30"}`} />
              <span className={`truncate text-sm font-medium ${i === 1 ? "text-flag" : ""}`}>{s.name}</span>
              {i < STEPS.length - 1 ? <span aria-hidden className="hidden h-px flex-1 bg-border sm:block" /> : null}
            </div>
            <p className="mt-1.5 pl-4 text-[13px] leading-snug text-muted-foreground">{s.note}</p>
          </li>
        ))}
      </ol>
    </div>
  );
}

