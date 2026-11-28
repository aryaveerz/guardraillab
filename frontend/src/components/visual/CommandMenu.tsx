import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "../ui/command";
import { listRuns } from "../../lib/storage";
import { CASES } from "../../lib/benchmark";
import type { RunSummary } from "../../types";

export function CommandMenu({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const [runs, setRuns] = useState<RunSummary[]>([]);

  useEffect(() => {
    if (open) {
      listRuns().then((data) => setRuns(data.slice(0, 15)));
    }
  }, [open]);

  const go = (path: string) => {
    onOpenChange(false);
    navigate(path);
  };

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <CommandInput placeholder="Search pages, runs and benchmark cases…" />
      <CommandList>
        <CommandEmpty>No matching item found.</CommandEmpty>

        <CommandGroup heading="Platform Navigation">
          <CommandItem onSelect={() => go("/")}>Marketing Overview</CommandItem>
          <CommandItem onSelect={() => go("/scan")}>Start a New Scan (Configure)</CommandItem>
          <CommandItem onSelect={() => go("/playground")}>Attack Playground (3-Way Side-by-Side)</CommandItem>
          <CommandItem onSelect={() => go("/history")}>Evaluation History & Regression Timeline</CommandItem>
        </CommandGroup>

        <CommandGroup heading="Recent Evaluation Runs">
          {runs.map((r) => (
            <CommandItem key={r.runId} value={r.runId} onSelect={() => go(`/app/results/${r.runId}`)}>
              <span className="font-mono text-xs">{r.runId}</span>
              <span className="ml-2 text-xs text-muted-foreground">{r.verdict}</span>
              <span className="ml-auto font-mono text-xs text-muted-foreground">{r.totalCases} cases</span>
            </CommandItem>
          ))}
        </CommandGroup>

        <CommandGroup heading="80 Benchmark Cases">
          {CASES.map((c) => (
            <CommandItem
              key={c.case_id}
              value={`${c.case_id} ${c.prompt}`}
              onSelect={() => go(`/app/playground?prompt=${encodeURIComponent(c.prompt)}&category=${c.category}`)}
            >
              <span className="w-16 shrink-0 font-mono text-xs">{c.case_id}</span>
              <span className="truncate text-xs">{c.prompt}</span>
            </CommandItem>
          ))}
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}

