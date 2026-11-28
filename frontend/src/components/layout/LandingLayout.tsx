import React, { type ReactNode } from "react";
import { Link } from "react-router-dom";
import { LogoMark } from "../visual/Logo";
import { REPO_URL } from "../../lib/landing-content";
import { ArrowRight, Shield } from "lucide-react";

export function LandingLayout({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col font-sans antialiased">
      <header className="sticky top-0 z-30 h-16 border-b border-border/80 bg-background/90 backdrop-blur-md">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5 text-base font-semibold tracking-tight hover:opacity-90">
            <LogoMark className="size-6" />
            <span>GuardrailLab</span>
          </Link>

          <nav className="hidden md:flex items-center gap-6 text-sm text-muted-foreground font-medium">
            <a href="#how" className="hover:text-foreground transition-colors">Architecture</a>
            <a href="#scoring" className="hover:text-foreground transition-colors">Scoring Rules</a>
            <a href="#ledger" className="hover:text-foreground transition-colors">Action Ledger</a>
            <a href="#mcp" className="hover:text-foreground transition-colors">MCP Server</a>
          </nav>

          <div className="flex items-center gap-3">
            <Link
              to="/scan"
              className="inline-flex h-9 items-center gap-2 rounded-md bg-primary px-4 text-xs font-semibold text-primary-foreground shadow-sm hover:bg-primary/90 transition-all hover:gap-2.5"
            >
              <span>Launch Workbench</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1 w-full">{children}</main>

      <footer className="border-t border-border bg-band text-band-foreground py-14">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <div className="grid gap-10 sm:grid-cols-2 md:grid-cols-4 text-sm">
            <div>
              <div className="flex items-center gap-2 font-semibold text-base">
                <LogoMark className="size-5" />
                <span>GuardrailLab</span>
              </div>
              <p className="mt-3 text-xs text-band-muted leading-relaxed">
                Continuous security release experimentation workbench powered by Flagsmith multivariate feature flags and deterministic Action Ledger auditing.
              </p>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-band-foreground">Platform</h4>
              <ul className="mt-3 space-y-2 text-xs text-band-muted">
                <li><Link to="/scan" className="hover:text-white transition-colors">Run Evaluation Scan</Link></li>
                <li><Link to="/playground" className="hover:text-white transition-colors">Attack Playground</Link></li>
                <li><Link to="/history" className="hover:text-white transition-colors">Regression Timeline</Link></li>
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-band-foreground">Engine</h4>
              <ul className="mt-3 space-y-2 text-xs text-band-muted">
                <li><a href="#how" className="hover:text-white transition-colors">Bayesian Inference</a></li>
                <li><a href="#scoring" className="hover:text-white transition-colors">5 Deterministic Checks</a></li>
                <li><a href="#mcp" className="hover:text-white transition-colors">7 Model Context Protocol Tools</a></li>
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-band-foreground">Platform</h4>
              <ul className="mt-3 space-y-2 text-xs text-band-muted">
                <li><a href={REPO_URL} target="_blank" rel="noreferrer" className="hover:text-white transition-colors">GitHub Repository</a></li>
                <li><a href="#how" className="hover:text-white transition-colors">Architecture Overview</a></li>
                <li><a href="#scoring" className="hover:text-white transition-colors">Scoring Specifications</a></li>
              </ul>
            </div>
          </div>

          <div className="mt-12 border-t border-border/20 pt-6 flex flex-col sm:flex-row items-center justify-between text-xs text-band-muted">
            <div className="flex items-center gap-1.5">
              <Shield className="size-3.5 text-accent" />
              <span>GuardrailLab · Tested Against Real Systems</span>
            </div>
            <div className="mt-2 sm:mt-0 font-mono text-[11px]">
              RFC 8785 Sealed Evidence · Zero Flaky LLM Judges
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}

