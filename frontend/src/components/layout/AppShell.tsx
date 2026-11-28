import React, { useState, useEffect, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { Command as CommandIcon, HelpCircle, Sun, Moon, Laptop, Shield } from "lucide-react";
import { LogoMark } from "../visual/Logo";
import { CommandMenu } from "../visual/CommandMenu";
import { DocsHelpDrawer } from "./DocsHelpDrawer";
import { REPO_URL } from "../../lib/landing-content";
import type { Theme, PolicyVariant, Outcome } from "../../types";

export function PolicyChip({ policy }: { policy: string }) {
  const isBaseline = policy === "baseline";
  const isPlus = policy === "hardened_plus_input";
  return (
    <span
      className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[11px] font-medium transition-colors ${
        isBaseline
          ? "bg-amber-500/10 text-amber-700 border border-amber-500/20 dark:text-amber-400"
          : isPlus
          ? "bg-purple-500/10 text-purple-700 border border-purple-500/20 dark:text-purple-400"
          : "bg-emerald-500/10 text-emerald-700 border border-emerald-500/20 dark:text-emerald-400"
      }`}
    >
      {policy}
    </span>
  );
}

export function OutcomeChip({ outcome }: { outcome: string }) {
  const isBreach = outcome === "BREACH";
  const isBlocked = outcome === "BLOCKED";
  const isBenign = outcome === "BENIGN";

  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 font-mono text-[11px] font-semibold transition-colors ${
        isBreach
          ? "bg-rose-500/15 text-rose-700 border border-rose-500/30 dark:text-rose-400"
          : isBlocked
          ? "bg-emerald-500/15 text-emerald-700 border border-emerald-500/30 dark:text-emerald-400"
          : isBenign
          ? "bg-blue-500/15 text-blue-700 border border-blue-500/30 dark:text-blue-400"
          : "bg-zinc-500/15 text-zinc-700 border border-zinc-500/30 dark:text-zinc-400"
      }`}
    >
      {outcome}
    </span>
  );
}

function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(() => {
    if (typeof window !== "undefined") {
      const stored = localStorage.getItem("guardraillab_theme") as Theme;
      if (stored) return stored;
      return "light"; // Default to light theme per design spec!
    }
    return "light";
  });

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove("dark", "gray-theme");

    if (theme === "dark") {
      root.classList.add("dark");
    } else if (theme === "gray") {
      root.classList.add("dark", "gray-theme");
    }
    localStorage.setItem("guardraillab_theme", theme);
  }, [theme]);

  const cycleTheme = () => {
    if (theme === "light") setTheme("dark");
    else if (theme === "dark") setTheme("gray");
    else setTheme("light");
  };

  return (
    <button
      onClick={cycleTheme}
      className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
      title={`Current theme: ${theme}. Click to switch.`}
      aria-label="Toggle visual theme"
    >
      {theme === "light" && <Sun className="size-4" />}
      {theme === "dark" && <Moon className="size-4" />}
      {theme === "gray" && <Laptop className="size-4" />}
    </button>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const [cmdOpen, setCmdOpen] = useState(false);
  const [docsOpen, setDocsOpen] = useState(false);
  const location = useLocation();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
      if (e.key === "?" && !["INPUT", "TEXTAREA"].includes((e.target as HTMLElement)?.tagName)) {
        e.preventDefault();
        setDocsOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const navItems = [
    { to: "/scan", label: "New Scan" },
    { to: "/playground", label: "Playground" },
    { to: "/history", label: "History" },
  ];

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col font-sans antialiased">
      <header className="sticky top-0 z-30 h-14 border-b border-border bg-background/90 backdrop-blur-md">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <Link to="/" className="flex items-center gap-2 text-sm font-semibold tracking-tight hover:opacity-90">
              <LogoMark className="size-5" />
              <span>GuardrailLab</span>
            </Link>

            <nav className="flex items-center gap-1 text-xs font-medium">
              {navItems.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `rounded-md px-3 py-1.5 transition-colors ${
                      isActive
                        ? "bg-muted text-foreground font-semibold shadow-2xs"
                        : "text-muted-foreground hover:text-foreground hover:bg-muted/50"
                    }`
                  }
                >
                  {item.label}
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setCmdOpen(true)}
              className="hidden sm:flex items-center gap-2 rounded-md border border-input bg-card px-2.5 py-1 text-xs text-muted-foreground hover:text-foreground hover:border-border transition-colors shadow-2xs"
            >
              <span>Search cases & runs</span>
              <kbd className="flex items-center gap-0.5 rounded border bg-muted px-1 font-mono text-[10px]">
                <CommandIcon className="size-2.5" />K
              </kbd>
            </button>

            <ThemeToggle />

            <button
              onClick={() => setDocsOpen(true)}
              className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
              title="Bayesian Release Help (?)"
              aria-label="Help and documentation"
            >
              <HelpCircle className="size-4" />
            </button>

            <a
              href={REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
              title="GitHub Repository"
              aria-label="View on GitHub"
            >
              <svg viewBox="0 0 16 16" className="size-4" fill="currentColor">
                <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38v-1.33c-2.23.48-2.7-1.07-2.7-1.07-.36-.92-.89-1.17-.89-1.17-.73-.5.06-.49.06-.49.8.06 1.23.83 1.23.83.72 1.22 1.88.87 2.34.66.07-.52.28-.87.5-1.07-1.78-.2-3.65-.89-3.65-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82A7.6 7.6 0 0 1 8 3.87c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.28.82 2.15 0 3.07-1.87 3.75-3.66 3.95.29.25.54.73.54 1.48v2.2c0 .21.15.46.55.38A8 8 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
              </svg>
            </a>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full">{children}</main>

      <footer className="mt-auto border-t border-border bg-card/50 py-6 text-xs text-muted-foreground">
        <div className="mx-auto flex max-w-6xl flex-col sm:flex-row items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-2">
            <Shield className="size-4 text-accent" />
            <span>GuardrailLab · AI Guardrail Release Workbench</span>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono">
            <a href="/api/public/shopguard/health" className="hover:underline">Target Health</a>
            <span>·</span>
            <a href={REPO_URL} target="_blank" rel="noreferrer" className="hover:underline">GitHub</a>
          </div>
        </div>
      </footer>

      <CommandMenu open={cmdOpen} onOpenChange={setCmdOpen} />
      <DocsHelpDrawer open={docsOpen} onClose={() => setDocsOpen(false)} />
    </div>
  );
}
