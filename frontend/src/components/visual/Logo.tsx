export function LogoMark({ className = "size-6" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="8" className="fill-primary" />
      <path d="M16 6l8 3v6.5c0 5-3.4 8.6-8 10.5-4.6-1.9-8-5.5-8-10.5V9z" fill="none" className="stroke-primary-foreground" strokeWidth="2" strokeLinejoin="round" />
      <path d="M13 21V11.5h6.5l-1.5 2.2 1.5 2.3H13" className="fill-primary-foreground" />
    </svg>
  );
}
