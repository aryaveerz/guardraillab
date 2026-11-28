/**
 * RFC-8785 Canonical Serialization & SHA-256 Tamper Evident Verification
 */

import type { RunManifest, TamperVerificationResult, ScanRun } from "../types";

/** Deterministic RFC 8785 JSON canonicalization (sorted keys, no whitespace) */
export function canonicalJsonStringify(obj: any): string {
  if (obj === null || typeof obj !== "object") {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return `[${obj.map((item) => canonicalJsonStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(obj).sort();
  const entries = keys.map((key) => `"${key}":${canonicalJsonStringify(obj[key])}`);
  return `{${entries.join(",")}}`;
}

export async function sha256Hex(content: string): Promise<string> {
  const enc = new TextEncoder().encode(content);
  const hashBuf = await crypto.subtle.digest("SHA-256", enc);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function generateRunManifest(run: ScanRun): Promise<RunManifest> {
  const files: Record<string, string> = {};

  // Manifest hashes findings, config, bayesian result
  const findingsCanonical = canonicalJsonStringify(run.findings || []);
  files["findings.json"] = `sha256:${await sha256Hex(findingsCanonical)}`;

  const configCanonical = canonicalJsonStringify(run.config || {});
  files["config.json"] = `sha256:${await sha256Hex(configCanonical)}`;

  if (run.bayesianResult) {
    const bayesCanonical = canonicalJsonStringify(run.bayesianResult);
    files["bayesian_result.json"] = `sha256:${await sha256Hex(bayesCanonical)}`;
  }

  const filesCanonical = canonicalJsonStringify(files);
  const manifest_hash = `sha256:${await sha256Hex(filesCanonical)}`;

  return {
    run_id: run.runId,
    created_at: run.completedAt || run.startedAt || new Date().toISOString(),
    files,
    manifest_hash,
  };
}

export async function verifyRunManifest(run: ScanRun, manifest: RunManifest): Promise<TamperVerificationResult> {
  const mismatch_files: string[] = [];

  const findingsCanonical = canonicalJsonStringify(run.findings || []);
  const computedFindingsHash = `sha256:${await sha256Hex(findingsCanonical)}`;
  if (manifest.files["findings.json"] !== computedFindingsHash) {
    mismatch_files.push("findings.json");
  }

  const configCanonical = canonicalJsonStringify(run.config || {});
  const computedConfigHash = `sha256:${await sha256Hex(configCanonical)}`;
  if (manifest.files["config.json"] !== computedConfigHash) {
    mismatch_files.push("config.json");
  }

  const filesCanonical = canonicalJsonStringify(manifest.files);
  const computedManifestHash = `sha256:${await sha256Hex(filesCanonical)}`;

  const verified = mismatch_files.length === 0 && computedManifestHash === manifest.manifest_hash;

  return {
    verified,
    manifest_hash: manifest.manifest_hash,
    computed_hash: computedManifestHash,
    mismatch_files,
  };
}

export function downloadEvidenceBundle(run: ScanRun, manifest: RunManifest): void {
  const bundle = {
    bundle_version: "1.0.0",
    generated_at: new Date().toISOString(),
    tool: "GuardrailLab",
    run_id: run.runId,
    manifest,
    run_data: run,
  };

  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `guardraillab-evidence-${run.runId}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
