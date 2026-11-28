import { animate, useInView, useReducedMotion } from "motion/react";
import { useEffect, useRef, useState } from "react";

/** Counts up once, the first time it scrolls into view. Static under reduced motion. */
export function InViewCount({ value, suffix = "", format = (n: number) => n.toLocaleString("en-US") }: { value: number; suffix?: string; format?: (n: number) => string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const seen = useInView(ref, { once: true, margin: "-10% 0px" });
  const reduce = useReducedMotion();
  const [v, setV] = useState(value);
  useEffect(() => {
    if (!seen || reduce) return setV(value);
    const c = animate(0, value, { duration: 0.9, ease: [0.2, 0.7, 0.2, 1], onUpdate: (n) => setV(Math.round(n)) });
    return () => c.stop();
  }, [seen, reduce, value]);
  return (
    <span ref={ref} className="font-tabular">
      {format(v)}
      {suffix}
    </span>
  );
}

