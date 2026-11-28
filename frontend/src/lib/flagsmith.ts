/**
 * Flagsmith Experimentation & Management Integration
 * Communicates with Flagsmith Edge API and Flagsmith Management API.
 */

const FLAGSMITH_EDGE_API = "https://edge.api.flagsmith.com/api/v1";

export interface FlagsmithStatus {
  connected: boolean;
  environmentKeySuffix: string;
  flagName: string;
  abortScanFlag: boolean;
  defaultPolicy: string;
}

export async function checkFlagsmithStatus(envKey?: string): Promise<FlagsmithStatus> {
  const key =
    envKey ||
    (typeof import.meta !== "undefined" && import.meta.env?.VITE_FLAGSMITH_SERVER_KEY) ||
    "offline";

  if (!key || key === "offline" || key.startsWith("mock_")) {
    return {
      connected: false,
      environmentKeySuffix: "offline",
      flagName: "llm_guardrail_policy",
      abortScanFlag: false,
      defaultPolicy: "hardened",
    };
  }

  try {
    const res = await fetch(`${FLAGSMITH_EDGE_API}/flags/`, {
      headers: { "X-Environment-Key": key },
    });
    if (!res.ok) throw new Error(`Flagsmith HTTP ${res.status}`);
    const flags = await res.json();
    const abortFlag = flags.find((f: any) => f.feature?.name === "guardraillab_abort_scan");
    const policyFlag = flags.find((f: any) => f.feature?.name === "llm_guardrail_policy");

    return {
      connected: true,
      environmentKeySuffix: key.slice(-4),
      flagName: "llm_guardrail_policy",
      abortScanFlag: Boolean(abortFlag?.enabled),
      defaultPolicy: policyFlag?.enabled ? (policyFlag.feature_state_value as string) : "hardened",
    };
  } catch (e) {
    return {
      connected: false,
      environmentKeySuffix: "error",
      flagName: "llm_guardrail_policy",
      abortScanFlag: false,
      defaultPolicy: "hardened",
    };
  }
}

/** Check if the emergency abort flag is currently activated */
export async function pollAbortFlag(envKey?: string): Promise<boolean> {
  const status = await checkFlagsmithStatus(envKey);
  return status.abortScanFlag;
}

function getBackendBaseUrl(): string {
  const configured =
    typeof import.meta !== "undefined" ? import.meta.env?.VITE_TARGET_APP_URL : undefined;
  // Preserve explicit empty string ("") so Docker/nginx relative /api/ proxy works
  const resolved = configured !== undefined ? configured : "http://localhost:8080";
  return resolved.replace(/\/+$/, "");
}

/** Promote hardened policy to 100% rollout via backend → Flagsmith Management API */
export async function promoteToFlagsmith(runId: string, variant: string = "hardened"): Promise<{ success: boolean; message: string }> {
  const baseUrl = getBackendBaseUrl();
  try {
    // The backend calls the Flagsmith Management API when FLAGSMITH_MANAGEMENT_API_KEY is set.
    const res = await fetch(`${baseUrl}/api/rollout/promote/${encodeURIComponent(runId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ variant }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      return {
        success: true,
        message: data.message ?? `Promote applied for run ${runId}.`,
      };
    }
    return {
      success: false,
      message: data.error ?? data.detail ?? `Backend returned HTTP ${res.status} while promoting run ${runId}.`,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Backend unreachable";
    return {
      success: false,
      message: `Promote failed for run ${runId}: ${reason}. Ensure GuardrailLab backend (${baseUrl}) is running.`,
    };
  }
}

/** Emergency rollback - revert llm_guardrail_policy to 100% baseline via backend → Flagsmith Management API */
export async function emergencyRollback(runId: string): Promise<{ success: boolean; message: string }> {
  const baseUrl = getBackendBaseUrl();
  try {
    const res = await fetch(`${baseUrl}/api/rollout/rollback/${encodeURIComponent(runId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ variant: "baseline" }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      return {
        success: true,
        message: data.message ?? `Rollback applied for run ${runId}.`,
      };
    }
    return {
      success: false,
      message: data.error ?? data.detail ?? `Backend returned HTTP ${res.status} during rollback for run ${runId}.`,
    };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Backend unreachable";
    return {
      success: false,
      message: `Rollback failed for run ${runId}: ${reason}. Ensure GuardrailLab backend (${baseUrl}) is running.`,
    };
  }
}
