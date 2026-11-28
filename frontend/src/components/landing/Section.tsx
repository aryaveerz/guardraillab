import type { ReactNode } from "react";

export function Section({ id, children, className = "" }: { id?: string; children: ReactNode; className?: string }) {
  return (
    <section id={id} className={`mx-auto max-w-6xl scroll-mt-20 px-4 py-20 sm:py-28 ${className}`}>
      {children}
    </section>
  );
}

export function SectionHeading({ title, lead }: { title: string; lead?: ReactNode }) {
  return (
    <div className="max-w-2xl">
      <h2 className="text-[28px] font-semibold leading-[1.15] tracking-[-0.02em] sm:text-[34px]">{title}</h2>
      {lead ? <p className="mt-4 text-[16px] leading-relaxed text-muted-foreground">{lead}</p> : null}
    </div>
  );
}

