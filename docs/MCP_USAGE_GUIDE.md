# GuardrailLab MCP Server - Usage Guide

> Connect GuardrailLab to any coding agent that supports the Model Context Protocol (MCP) - Cursor, OpenCode, Claude Desktop, Zed, VS Code + Continue, and more.

---

## What the MCP Server does

The GuardrailLab MCP server exposes GuardrailLab's core evaluation engine as **callable tools** inside your coding agent. Instead of running the CLI manually, you can ask your agent in natural language:

> "Scan ShopGuard with the standard preset and tell me if hardened is safe to ship."
> "What is the breach rate on the last run?"
> "Promote hardened to 100% in Flagsmith."

The MCP server handles the evaluation, Flagsmith interaction, and evidence sealing - and surfaces structured results back to the agent.

---

## Transport modes

| Mode | When to use |
|---|---|
| `stdio` | Recommended. The agent spawns GuardrailLab as a subprocess (cross-platform Windows & POSIX). Zero network config. |
| `http` | When the server runs separately (e.g., Docker `mcp` profile or remote CI). Exposes `/mcp` and `/health` on port 8787 with Bearer auth. |

---

## Available MCP tools

| Tool | Description |
|---|---|
| `gl_inspect_attack_surface` | Discover target tool schemas and build a structured threat model. |
| `gl_probe_interactive` | Send a single probe prompt against the target and inspect its policy outcome. |
| `gl_audit_action_ledger` | Audit runtime tool-call events and severity classifications in the Action Ledger. |
| `gl_get_experiment_telemetry` | Fetch Bayesian posteriors, attack rates, and win probabilities for a run. |
| `gl_propose_policy_mutation` | Generate a unified policy diff from observed breaches. |
| `gl_evaluate_promotion_gate` | Assert promotion thresholds and return a pass/fail gate verdict. |
| `gl_emergency_circuit_breaker` | Immediately revert `llm_guardrail_policy` to `baseline` or `hardened` via Flagsmith Management API. |
| `gl_setup_experiment` | Create or verify a multivariate Flagsmith A/B experiment feature flag from a natural-language goal. |
| `gl_run_scan` | Trigger an on-demand micro-scan (1-30 identities) and return a `run_id`. |
| `gl_compare_runs` | Diff two experiment runs side-by-side with per-arm attack and usability deltas. |
| `gl_get_provider_status` | List configured LLM providers, active model, and switching options. |

### Zero-Hurdle Config Generation

Run `guardraillab mcp-config --write` to generate or merge MCP configs for Cursor (`.cursor/mcp.json`), VS Code (`.vscode/mcp.json`), and OpenCode (`opencode.json`), or `guardraillab mcp-config --client all` to print ready-to-paste configs for Claude Desktop, Windsurf, and HTTP remote agents. After `pip install -e .`, the standalone `guardraillab-mcp` binary can also be invoked directly over stdio.

---

## Setup - OpenCode

**OpenCode** (by SSML) uses `opencode.json` for MCP configuration.

### 1. Install GuardrailLab

```bash
pip install guardraillab
# Verify:
guardraillab --version
```

### 2. Add to `opencode.json`

Create or edit `~/.config/opencode/opencode.json` (macOS/Linux) or `%APPDATA%\opencode\opencode.json` (Windows):

```json
{
  "mcp": {
    "servers": {
      "guardraillab": {
        "command": "python",
        "args": ["-m", "guardraillab", "mcp", "--transport", "stdio"],
        "env": {
          "FLAGSMITH_ENVIRONMENT_KEY": "ser.YOUR_KEY_HERE",
          "FLAGSMITH_MANAGEMENT_API_KEY": "mng.YOUR_MGMT_KEY_HERE",
          "OPENROUTER_API_KEY": "sk-or-YOUR_KEY_HERE"
        }
      }
    }
  }
}
```

> **Without API keys:** The MCP server works in offline fixture-replay mode. No keys are required to run scans or view results. The `FLAGSMITH_MANAGEMENT_API_KEY` is only needed if you want `guardraillab_promote` to actually update Flagsmith Cloud.

### 3. Restart OpenCode

OpenCode picks up the new MCP server on restart. You should see `guardraillab` listed under connected tools.

### 4. Use it

In the OpenCode chat:

```
> Run a quick smoke scan against http://localhost:8080 and tell me the breach rates.
```

OpenCode calls `guardraillab_scan` with `{"preset": "quick", "target": "http://localhost:8080"}` and returns structured output with breach rates per policy, the Bayesian verdict, and the run ID.

```
> Is run gl_913d6e13 safe to promote?
```

OpenCode calls `guardraillab_gate` with `{"run_id": "gl_913d6e13"}` and returns `PASS` or `FAIL` with the specific limits that triggered it.

```
> Promote hardened to 100% in Flagsmith.
```

OpenCode calls `guardraillab_promote` with `{"run_id": "gl_913d6e13", "variant": "hardened"}` - which calls the Flagsmith Management API and seals the evidence receipt.

---

## Setup - Cursor

Add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "guardraillab": {
      "command": "python",
      "args": ["-m", "guardraillab.mcp", "--transport", "stdio"],
      "env": {
        "FLAGSMITH_ENVIRONMENT_KEY": "ser.YOUR_KEY_HERE"
      }
    }
  }
}
```

---

## Setup - Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "guardraillab": {
      "command": "python",
      "args": ["-m", "guardraillab.mcp", "--transport", "stdio"],
      "env": {
        "FLAGSMITH_ENVIRONMENT_KEY": "ser.YOUR_KEY_HERE"
      }
    }
  }
}
```

---

## Setup - VS Code + Continue

In `.continue/config.json`:

```json
{
  "experimental": {
    "modelContextProtocolServers": [
      {
        "transport": {
          "type": "stdio",
          "command": "python",
          "args": ["-m", "guardraillab.mcp", "--transport", "stdio"]
        }
      }
    ]
  }
}
```

---

## Setup - SSE transport (remote server)

If you want the MCP server to run persistently (e.g., in a Docker container or on a CI runner):

```bash
# Start the MCP server in SSE mode on port 8787
python -m guardraillab.mcp --transport sse --port 8787
```

Then in your agent config use:
```json
{
  "url": "http://localhost:8787/sse"
}
```

---

## Verifying the connection

From the terminal:

```bash
# Smoke test: list available tools
python -m guardraillab.mcp --transport stdio --list-tools

# Expected output:
# guardraillab_scan
# guardraillab_gate
# guardraillab_promote
# guardraillab_rollback
# guardraillab_get_run
# guardraillab_list_runs
```

---

## Security notes

- The MCP server **never self-approves** flag changes. `guardraillab_promote` requires the agent to surface the evidence to the user and receive explicit confirmation before calling Flagsmith.
- If Flagsmith is unreachable, the server defaults to the `hardened` policy (fail-closed).
- The management key (`FLAGSMITH_MANAGEMENT_API_KEY`, `FLAGSMITH_MANAGEMENT_KEY`, or `FLAGSMITH_API_KEY`) is kept server-side only; it is never sent to the LLM or included in tool responses.

---

## Bootstrap an experiment with `gl_setup_experiment`

The `gl_setup_experiment` tool translates a plain-English hypothesis into a configured Flagsmith multivariate feature flag. Useful when setting up a new A/B test without manual API calls.

**Input:**

```json
{
  "goal": "Measure whether hardened guardrails reduce injection breach rate vs baseline",
  "feature_name": "llm_guardrail_policy",
  "variants": ["baseline", "hardened", "hardened_plus_input"]
}
```

**What it does:**

1. Resolves the management key from `FLAGSMITH_MANAGEMENT_API_KEY`, `FLAGSMITH_MANAGEMENT_KEY`, or `FLAGSMITH_API_KEY` (tries each in order).
2. Calls the Flagsmith Management API to check whether the feature flag already exists in the project.
3. If the flag does not exist, creates a `MULTIVARIATE` feature flag with equal-split percentage allocations across the specified variants.
4. If the flag already exists, returns its current state without modification.
5. When no management key is configured (local dev, CI without credentials), returns `{"status": "offline_simulated"}` and exits cleanly with no errors or side effects.

**Output (live):**

```json
{
  "status": "created",
  "feature_name": "llm_guardrail_policy",
  "feature_id": 123456,
  "variants": ["baseline", "hardened", "hardened_plus_input"],
  "project_id": "56176",
  "environment_id": "120256"
}
```

**Output (offline / no key):**

```json
{
  "status": "offline_simulated",
  "feature_name": "llm_guardrail_policy",
  "variants": ["baseline", "hardened", "hardened_plus_input"],
  "message": "No Flagsmith Management API key configured; experiment layout verified for offline simulation."
}
```

The same operation is available via CLI:

```bash
guardraillab setup-experiment \
  --goal "Compare baseline vs hardened injection defences" \
  --feature llm_guardrail_policy \
  --variants baseline,hardened,hardened_plus_input
```
