import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

// Small, dependency-free highlighter tuned for shell and JSON snippets.
function highlight(line: string) {
  if (/^\s*#/.test(line)) return <span className="text-muted-foreground">{line}</span>;
  const parts = line.split(/("[^"]*"|'[^']*'|\s--?[a-z][\w-]*|\bguardraillab\b|\bcurl\b|\bpip\b)/g);
  return parts.map((p, i) => {
    if (!p) return null;
    if (/^["']/.test(p)) return <span key={i} className="text-success">{p}</span>;
    if (/^\s--?/.test(p)) return <span key={i} className="text-primary">{p}</span>;
    if (/^(guardraillab|curl|pip)$/.test(p)) return <span key={i} className="font-medium text-foreground">{p}</span>;
    return <span key={i}>{p}</span>;
  });
}

export function CodeBlock({ code, label }: { code: string; label: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setDone(true);
      toast.success("Copied");
      setTimeout(() => setDone(false), 1600);
    } catch {
      toast.error("Copy didn't work. Select the text and copy it by hand.");
    }
  };
  return (
    <div className="relative rounded-lg border bg-background">
      <div className="flex items-center justify-between border-b px-4 py-2">
        <span className="text-xs text-muted-foreground">{label}</span>
        <button onClick={copy} className="inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring">
          {done ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
          {done ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="overflow-x-auto p-4 font-mono text-[12.5px] leading-[1.7] text-foreground/85">
        {code.split("\n").map((l, i) => (
          <div key={i}>{l ? highlight(l) : "\u00a0"}</div>
        ))}
      </pre>
    </div>
  );
}

