/**
 * Minimal OSV.dev batch client used to look up OpenSSF malicious-package (MAL-*) advisories.
 * The client is an interface so tests can inject a mock and never touch the network.
 */

export const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';
/** OSV rejects batches larger than 1000 queries. */
export const OSV_MAX_BATCH_SIZE = 1000;
export const OSV_DEFAULT_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export interface OsvQuery {
  name: string;
  version: string;
}

export interface OsvVulnRef {
  id: string;
}

/** Returns one array of advisory refs per query, in query order. Rejects on any failure. */
export interface OsvClient {
  queryBatch(queries: OsvQuery[]): Promise<OsvVulnRef[][]>;
}

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal },
) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

export interface OsvClientOptions {
  fetchImpl?: FetchLike;
  url?: string;
  timeoutMs?: number;
}

export function createOsvClient(opts: OsvClientOptions = {}): OsvClient {
  const url = opts.url ?? OSV_QUERYBATCH_URL;
  const timeoutMs = opts.timeoutMs ?? OSV_DEFAULT_TIMEOUT_MS;
  const fetchImpl: FetchLike = opts.fetchImpl ?? ((u, init) => fetch(u, init));

  return {
    async queryBatch(queries: OsvQuery[]): Promise<OsvVulnRef[][]> {
      if (queries.length === 0) return [];
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetchImpl(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            queries: queries.map((q) => ({ package: { name: q.name, ecosystem: 'npm' }, version: q.version })),
          }),
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`OSV responded with HTTP ${res.status}`);
        const text = await res.text();
        if (text.length > MAX_RESPONSE_BYTES) throw new Error('OSV response too large');
        return parseBatchResponse(JSON.parse(text), queries.length);
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export function parseBatchResponse(body: unknown, expected: number): OsvVulnRef[][] {
  const results = (body as { results?: unknown } | null)?.results;
  if (!Array.isArray(results) || results.length !== expected) {
    throw new Error('Unexpected OSV response shape');
  }
  return results.map((r) => {
    const vulns = (r as { vulns?: unknown } | null)?.vulns;
    if (!Array.isArray(vulns)) return [];
    return vulns
      .map((v) => (v as { id?: unknown } | null)?.id)
      .filter((id): id is string => typeof id === 'string')
      .map((id) => ({ id }));
  });
}

export interface OsvHit extends OsvQuery {
  /** Advisory IDs starting with MAL-. */
  malIds: string[];
  /** Any other advisory IDs (CVE/GHSA). Reported separately and never treated as malware. */
  otherIds: string[];
}

export interface OsvCheckResult {
  source: 'osv' | 'offline';
  hits: OsvHit[];
  /** Why the offline fallback was used, if it was. */
  reason?: string;
  /** Queries answered by the built-in fallback list (only set when source is 'offline'). */
  fallbackHits: OsvQuery[];
}

export interface OsvCheckOptions {
  client?: OsvClient;
  /** Skip the network entirely and use only the built-in fallback list. */
  offline?: boolean;
  chunkSize?: number;
  /** Package names flagged without network access. */
  fallbackNames?: ReadonlySet<string>;
}

export function isMalAdvisory(id: string): boolean {
  return id.startsWith('MAL-');
}

/** Split into chunks of at most `size` items. */
export function chunk<T>(items: T[], size: number): T[][] {
  const n = Math.max(1, Math.min(Math.floor(size) || OSV_MAX_BATCH_SIZE, OSV_MAX_BATCH_SIZE));
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += n) out.push(items.slice(i, i + n));
  return out;
}

/**
 * Look up packages on OSV in batches. Never throws: if offline mode is set or any batch fails
 * (network error, timeout, non-2xx, bad payload) the whole result falls back to the built-in list.
 */
export async function checkPackagesOnOsv(queries: OsvQuery[], opts: OsvCheckOptions = {}): Promise<OsvCheckResult> {
  const unique = new Map<string, OsvQuery>();
  for (const q of queries) unique.set(`${q.name}@${q.version}`, { name: q.name, version: q.version });
  const list = [...unique.values()];

  const offline = (reason: string): OsvCheckResult => ({
    source: 'offline',
    hits: [],
    reason,
    fallbackHits: list.filter((q) => opts.fallbackNames?.has(q.name)),
  });

  if (opts.offline) return offline('offline mode');
  if (list.length === 0) return { source: 'osv', hits: [], fallbackHits: [] };

  const client = opts.client ?? createOsvClient();
  const hits: OsvHit[] = [];
  try {
    for (const part of chunk(list, opts.chunkSize ?? OSV_MAX_BATCH_SIZE)) {
      const results = await client.queryBatch(part);
      if (!Array.isArray(results) || results.length !== part.length) throw new Error('Unexpected OSV result count');
      part.forEach((q, i) => {
        const ids = (results[i] ?? []).map((v) => v.id);
        const malIds = ids.filter(isMalAdvisory);
        const otherIds = ids.filter((id) => !isMalAdvisory(id));
        if (malIds.length > 0 || otherIds.length > 0) hits.push({ ...q, malIds, otherIds });
      });
    }
  } catch (err) {
    return offline(err instanceof Error ? err.message : String(err));
  }
  return { source: 'osv', hits, fallbackHits: [] };
}
