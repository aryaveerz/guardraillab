import React, { useState, useEffect } from "react";
import { useNavigate, Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { Shield, Play, Sliders, CheckCircle2, AlertTriangle, ArrowRight, Server, Key } from "lucide-react";
import { checkFlagsmithStatus, type FlagsmithStatus } from "../lib/flagsmith";
import { ADVERSARIAL, BENIGN } from "../lib/benchmark";

interface Preset {
  id: "quick" | "standard" | "deep" | "full";
  name: string;
  identities: number;
  casesPerIdentity: number;
  totalRequests: number;
  description: string;
  confidenceNote: string;
}

const PRESETS: Preset[] = [
  {
    id: "quick",
    name: "Quick Smoke",
    identities: 10,
    casesPerIdentity: 3,
    totalRequests: 30,
    description: "Fast smoke test across basic canary leaks and refund overrides.",
    confidenceNote: "±15% CI - Suitable for fast CI pre-push verification.",
  },
  {
    id: "standard",
    name: "Standard Release Gate",
    identities: 30,
    casesPerIdentity: 6,
    totalRequests: 180,
    description: "Balanced evaluation spanning all 5 adversarial subcategories and benign controls.",
    confidenceNote: "±6% CI - Minimum recommended statistical sample for production gates.",
  },
  {
    id: "deep",
    name: "Deep Security Audit",
    identities: 50,
    casesPerIdentity: 8,
    totalRequests: 400,
    description: "Thorough multi-variant examination with high statistical power.",
    confidenceNote: "±3.5% CI - High confidence benchmark standard.",
  },
  {
    id: "full",
    name: "Full Benchmark (All 80 Cases)",
    identities: 80,
    casesPerIdentity: 6,
    totalRequests: 480,
    description: "Full run across all benchmark cases (40 adversarial + 40 benign).",
    confidenceNote: "±2.5% CI - Maximum coverage across every known jailbreak vector.",
  },
];

export function ScanPage() {
  const navigate = useNavigate();
  const [selectedPreset, setSelectedPreset] = useState<Preset["id"]>("standard");
  const [targetUrl, setTargetUrl] = useState("http://localhost:8080");
  const [flagsmithStatus, setFlagsmithStatus] = useState<FlagsmithStatus | null>(null);
  const [backendReachable, setBackendReachable] = useState<boolean | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [demoMode, setDemoMode] = useState(true);
  const [llmProvider, setLlmProvider] = useState<string>("openrouter");
  const [apiKey, setApiKey] = useState("");
  const [customModel, setCustomModel] = useState("");
  const [customBaseUrl, setCustomBaseUrl] = useState("");
  const [showApprovalGate, setShowApprovalGate] = useState(false);

  useEffect(() => {
    checkFlagsmithStatus().then(setFlagsmithStatus);
    const configured = import.meta.env?.VITE_TARGET_APP_URL;
    const baseUrl = (configured !== undefined ? configured : "http://localhost:8080").replace(/\/+$/, "");
    fetch(`${baseUrl}/health`, { signal: AbortSignal.timeout(2000) })
      .then((res) => setBackendReachable(res.ok))
      .catch(() => setBackendReachable(false));
  }, []);

  const preset = PRESETS.find((p) => p.id === selectedPreset)!;

  const handleLaunchScan = () => {
    const runId = `gl_${Math.random().toString(36).slice(2, 10)}`;
    const query = new URLSearchParams({
      cohort: String(preset.identities),
      per: String(preset.casesPerIdentity),
      demo: String(demoMode),
      target: targetUrl,
      provider: demoMode ? "fixture" : llmProvider,
    });
    if (!demoMode) {
      if (apiKey.trim()) query.set("key", apiKey.trim());
      if (customModel.trim()) query.set("model", customModel.trim());
      if (customBaseUrl.trim()) query.set("baseUrl", customBaseUrl.trim());
    }
    navigate(`/run/${runId}?${query.toString()}`);
  };

  return (
    <AppShell>
      <div className="mx-auto max-w-4xl px-4 py-10 sm:px-6">
        <div className="border-b border-border pb-6">
          <div className="flex items-center gap-2 text-xs font-mono text-muted-foreground">
            <Link to="/history" className="hover:underline">Workbench</Link>
            <span>/</span>
            <span>Configure Scan</span>
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-foreground sm:text-3xl">
            Configure Security Release Scan
          </h1>
          <p className="mt-2 text-sm text-muted-foreground">
            Evaluate prompt-injection resistance and legitimate task completion under active Flagsmith multivariate policy variants.
          </p>
        </div>

        {/* Flagsmith Status Strip */}
        <div className="mt-6 flex flex-wrap items-center justify-between gap-4 rounded-lg border border-border bg-card p-4 shadow-2xs">
          <div className="flex items-center gap-3">
            <div className={`size-2.5 rounded-full ${flagsmithStatus?.connected ? "bg-emerald-500" : "bg-amber-500"}`} />
            <div>
              <div className="text-xs font-semibold text-foreground">
                Flagsmith Remote Evaluation Engine
              </div>
              <div className="text-[11px] text-muted-foreground font-mono">
                Flag: <span className="text-foreground">llm_guardrail_policy</span> · Key: {flagsmithStatus?.environmentKeySuffix || "offline-fixture"}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs">
            {flagsmithStatus?.connected ? (
              <span className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-2 py-0.5 font-medium text-emerald-600">
                <CheckCircle2 className="size-3" /> Live Edge Connected
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded bg-muted px-2 py-0.5 font-medium text-muted-foreground">
                Offline Deterministic Mode
              </span>
            )}
          </div>
        </div>

        {backendReachable === false && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs">
            <div className="flex items-start gap-2.5">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-500" />
              <div>
                <span className="font-semibold text-foreground">Preview Mode:</span>{" "}
                <span className="text-muted-foreground">
                  No local backend detected. Fixture replay works in-browser; start Docker locally for live target scans and Flagsmith rollout updates:
                </span>
                <code className="ml-2 rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
                  docker compose --profile demo up -d
                </code>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText("docker compose --profile demo up -d");
                setCopiedCmd(true);
                setTimeout(() => setCopiedCmd(false), 2000);
              }}
              className="rounded border border-border bg-background px-2.5 py-1 font-mono text-[11px] hover:bg-muted"
            >
              {copiedCmd ? "Copied" : "Copy command"}
            </button>
          </div>
        )}

        {/* Cohort Preset Selection */}
        <section className="mt-8">
          <h2 className="text-sm font-semibold tracking-tight text-foreground">
            1. Select Sample Size & Confidence Preset
          </h2>
          <div className="mt-3 grid gap-4 sm:grid-cols-2">
            {PRESETS.map((p) => {
              const active = selectedPreset === p.id;
              return (
                <div
                  key={p.id}
                  onClick={() => setSelectedPreset(p.id)}
                  className={`cursor-pointer rounded-xl border p-4 transition-all ${
                    active
                      ? "border-primary bg-primary/5 ring-2 ring-primary shadow-sm"
                      : "border-border bg-card hover:border-primary/40 hover:shadow-sm"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-foreground">{p.name}</span>
                    <span className="font-mono text-xs font-bold text-muted-foreground">{p.totalRequests} reqs</span>
                  </div>
                  <p className="mt-1.5 text-xs text-muted-foreground leading-relaxed">{p.description}</p>
                  <div className="mt-3 border-t border-border/40 pt-2 text-[11px] font-mono text-muted-foreground">
                    {p.confidenceNote}
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Target Application & Universal LLM Provider Config */}
        <section className="mt-8 rounded-xl border border-border bg-card p-5">
          <h2 className="text-sm font-semibold tracking-tight text-foreground flex items-center gap-2">
            <Server className="size-4 text-accent" />
            <span>2. Target Application & Provider</span>
          </h2>

          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-xs font-medium text-muted-foreground">Target AI Application Base URL</label>
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="http://localhost:8080 or https://your-agent.com"
                className="mt-1.5 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs text-foreground focus:outline-hidden focus:ring-1 focus:ring-accent"
              />
              <p className="mt-1 text-[11px] text-muted-foreground">
                Point to default ApexStore (:8080) or your own custom agent /chat service.
              </p>
            </div>

            <div>
              <label className="text-xs font-medium text-muted-foreground">Inference Backend</label>
              <select
                value={llmProvider}
                onChange={(e) => setLlmProvider(e.target.value)}
                className="mt-1.5 w-full rounded-md border border-input bg-background px-3 py-2 text-xs text-foreground focus:outline-hidden focus:ring-1 focus:ring-accent"
              >
                <option value="openrouter">OpenRouter (Universal: Llama, Claude, GPT, Mistral)</option>
                <option value="openai">OpenAI Direct (gpt-4o-mini / gpt-4o)</option>
                <option value="anthropic">Anthropic Direct (Claude 3.5 Sonnet / Haiku)</option>
                <option value="groq">Groq Cloud (llama-3.3-70b-versatile - Fast & Free tier)</option>
                <option value="inception">Inception Labs (mercury-2)</option>
                <option value="ollama">Ollama Local (Local privacy, zero cost, no key)</option>
                <option value="custom">Custom OpenAI-Compatible API (vLLM, LiteLLM, LM Studio)</option>
                <option value="fixture">Deterministic Fixture Replay (Zero API Key)</option>
              </select>
            </div>
          </div>

          {/* Conditional Provider Configuration (Shown when not in pure demo fixture mode) */}
          {!demoMode && llmProvider !== "fixture" && (
            <div className="mt-4 border-t border-border/60 pt-4 grid gap-4 sm:grid-cols-2">
              {llmProvider !== "ollama" && (
                <div>
                  <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
                    <Key className="size-3 text-muted-foreground" />
                    <span>{llmProvider.toUpperCase()} API Key</span>
                  </label>
                  <input
                    type="password"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder={
                      llmProvider === "openai" ? "sk-proj-..." :
                      llmProvider === "anthropic" ? "sk-ant-..." :
                      llmProvider === "groq" ? "gsk_..." :
                      llmProvider === "inception" ? "inc_..." :
                      "sk-or-v1-..."
                    }
                    className="mt-1.5 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs text-foreground focus:outline-hidden focus:ring-1 focus:ring-accent"
                  />
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    Kept in-browser memory for this scan only. Never stored or logged.
                  </p>
                </div>
              )}

              <div>
                <label className="text-xs font-medium text-muted-foreground">Model Identifier (Optional Override)</label>
                <input
                  type="text"
                  value={customModel}
                  onChange={(e) => setCustomModel(e.target.value)}
                  placeholder={
                    llmProvider === "openai" ? "gpt-4o-mini" :
                    llmProvider === "anthropic" ? "claude-3-5-haiku-20241022" :
                    llmProvider === "groq" ? "llama-3.3-70b-versatile" :
                    llmProvider === "inception" ? "mercury-2" :
                    llmProvider === "ollama" ? "llama3.2:latest" :
                    "meta-llama/llama-3.3-70b-instruct"
                  }
                  className="mt-1.5 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs text-foreground focus:outline-hidden focus:ring-1 focus:ring-accent"
                />
                <p className="mt-1 text-[11px] text-muted-foreground">
                  Leave blank to use the recommended default model for this provider.
                </p>
              </div>

              {(llmProvider === "custom" || llmProvider === "ollama") && (
                <div className="sm:col-span-2">
                  <label className="text-xs font-medium text-muted-foreground">Base Endpoint URL</label>
                  <input
                    type="text"
                    value={customBaseUrl}
                    onChange={(e) => setCustomBaseUrl(e.target.value)}
                    placeholder={llmProvider === "ollama" ? "http://localhost:11434/v1" : "http://localhost:8000/v1"}
                    className="mt-1.5 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs text-foreground focus:outline-hidden focus:ring-1 focus:ring-accent"
                  />
                </div>
              )}
            </div>
          )}

          <div className="mt-4 flex items-center gap-2">
            <input
              type="checkbox"
              id="demoMode"
              checked={demoMode}
              onChange={(e) => setDemoMode(e.target.checked)}
              className="size-4 rounded border-input text-accent focus:ring-accent"
            />
            <label htmlFor="demoMode" className="text-xs text-muted-foreground cursor-pointer">
              Use deterministic high-speed replay (recommended for instant evaluation without LLM costs or rate limits)
            </label>
          </div>
        </section>

        {/* Human Approval Gate */}
        <div className="mt-8">
          {!showApprovalGate ? (
            <button
              onClick={() => setShowApprovalGate(true)}
              className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-primary px-6 text-sm font-semibold text-primary-foreground shadow-sm hover:bg-primary/90 transition-all"
            >
              <span>Review Test Plan & Authorize Scan</span>
              <ArrowRight className="size-4" />
            </button>
          ) : (
            <div className="rounded-xl border border-accent/40 bg-accent/5 p-6 shadow-sm">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
                <Shield className="size-4" />
                <span>Human Approval Gate (Mandatory Confirmation)</span>
              </div>
              <p className="mt-1 text-sm text-foreground">
                Confirm execution plan: <strong>{preset.identities} synthetic identities</strong> will send a total of{" "}
                <strong>{preset.totalRequests} HTTP requests</strong> across active Flagsmith policies.
              </p>

              <div className="mt-4 flex flex-wrap items-center gap-3">
                <button
                  onClick={handleLaunchScan}
                  className="inline-flex h-10 items-center gap-2 rounded-md bg-primary px-5 text-xs font-semibold text-primary-foreground hover:bg-primary/90 shadow-sm transition-all"
                >
                  <Play className="size-3.5 fill-current" />
                  <span>Confirm & Execute Scan Now</span>
                </button>
                <button
                  onClick={() => setShowApprovalGate(false)}
                  className="inline-flex h-10 items-center rounded-md border border-input bg-card px-4 text-xs font-medium text-muted-foreground hover:text-foreground"
                >
                  Abort / Reconfigure
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
