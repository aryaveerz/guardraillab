import { InViewCount } from "./InViewCount";

export function ProofStrip({ items }: { items: { value: number; suffix?: string; label: string }[] }) {
  return (
    <div className="border-b bg-card">
      <dl className="mx-auto grid max-w-6xl grid-cols-2 px-4 md:grid-cols-4">
        {items.map((it, i) => (
          <div key={it.label} className={`py-8 pr-4 md:py-10 ${i > 0 ? "md:border-l md:pl-8" : ""} ${i % 2 === 1 ? "border-l pl-6 md:pl-8" : ""} ${i >= 2 ? "border-t md:border-t-0" : ""}`}>
            <dt className="sr-only">{it.label}</dt>
            <dd className="text-[34px] font-semibold leading-none tracking-[-0.02em] sm:text-[40px]">
              <InViewCount value={it.value} {...(it.suffix ? { suffix: it.suffix } : {})} />
            </dd>
            <dd aria-hidden className="mt-2 max-w-[14rem] text-sm leading-snug text-muted-foreground">{it.label}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

