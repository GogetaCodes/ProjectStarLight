/**
 * Runtime configuration fetched from /config.json at app boot.
 *
 * BF8 gate 18: No secrets are compiled into the bundle. The API base URL
 * is resolved at runtime so operators can rebase the dashboard without
 * re-building the Docker image.
 *
 * The API key itself is entered by the operator via the Settings page
 * and persisted in localStorage only — never shipped in any env file.
 */

export interface RuntimeConfig {
  api_base: string;
}

const DEFAULT_CONFIG: RuntimeConfig = {
  api_base: '/api',
};

let cached: RuntimeConfig | null = null;

export async function loadRuntimeConfig(): Promise<RuntimeConfig> {
  if (cached) return cached;
  try {
    const resp = await fetch('/config.json', {
      cache: 'no-store',
      credentials: 'omit',
    });
    if (!resp.ok) throw new Error(`config.json ${resp.status}`);
    const body = (await resp.json()) as Partial<RuntimeConfig>;
    cached = {
      api_base:
        typeof body.api_base === 'string' && body.api_base.length > 0
          ? body.api_base
          : DEFAULT_CONFIG.api_base,
    };
  } catch {
    cached = { ...DEFAULT_CONFIG };
  }
  return cached;
}

/** Synchronous access — returns defaults until loadRuntimeConfig() resolves. */
export function runtimeConfig(): RuntimeConfig {
  return cached ?? DEFAULT_CONFIG;
}
