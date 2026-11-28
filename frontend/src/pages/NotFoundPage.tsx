import React from "react";
import { Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { ShieldAlert, ArrowLeft } from "lucide-react";

export function NotFoundPage() {
  return (
    <AppShell>
      <div className="mx-auto max-w-xl px-4 py-28 text-center">
        <div className="mx-auto flex size-12 items-center justify-center rounded-full bg-rose-500/10 text-rose-600 mb-4">
          <ShieldAlert className="size-6" />
        </div>
        <h1 className="text-2xl font-bold tracking-tight text-foreground">Page Not Found (404)</h1>
        <p className="mt-2 text-sm text-muted-foreground leading-relaxed">
          The requested route or evaluation run does not exist. Verify the target URL or check the run catalog.
        </p>
        <div className="mt-6">
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-xs font-semibold text-white shadow-2xs hover:bg-accent/90"
          >
            <ArrowLeft className="size-3.5" />
            <span>Return to Workbench Home</span>
          </Link>
        </div>
      </div>
    </AppShell>
  );
}
