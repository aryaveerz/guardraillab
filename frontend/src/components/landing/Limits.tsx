import { Link } from "react-router-dom";
import { LIMITS } from "../../lib/landing-content";
import { Section, SectionHeading } from "./Section";

export function Limits() {
  return (
    <Section id="limits" className="border-t">
      <SectionHeading title="What it doesn't do" lead="Knowing the edges of a tool is part of trusting it." />
      <dl className="mt-10 grid gap-10 md:grid-cols-3">
        {LIMITS.map((l) => (
          <div key={l.title} className="border-t pt-5">
            <dt className="font-medium">{l.title}</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">{l.body}</dd>
          </div>
        ))}
      </dl>
    </Section>
  );
}

export function Closing() {
  return (
    <section className="border-t">
      <div className="mx-auto max-w-3xl px-4 py-24 text-center sm:py-32">
        <p className="font-serif text-[32px] leading-[1.2] tracking-[-0.01em] sm:text-[44px]">Ship the stricter guardrail when the evidence says so.</p>
        <div className="mt-10 flex flex-wrap justify-center gap-3">
          <Link to="/scan" className="inline-flex h-11 items-center rounded-md bg-primary px-5 text-sm font-medium text-primary-foreground shadow-sm transition-colors hover:bg-primary/90">Run a scan</Link>
          <Link to="/playground" className="inline-flex h-11 items-center rounded-md border bg-card px-5 text-sm font-medium transition-colors hover:bg-muted">Try one prompt</Link>
        </div>
      </div>
    </section>
  );
}


