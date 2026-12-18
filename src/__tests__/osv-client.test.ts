import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import {
  FetchLike,
  OsvClient,
  OsvQuery,
  OSV_MAX_BATCH_SIZE,
  checkPackagesOnOsv,
  chunk,
  createOsvClient,
} from '../utils/osv-client.js';
import { DependencyAnalyzer, KNOWN_MALICIOUS_PACKAGES } from '../analyzers/dependency-analyzer.js';
import { VettrEngine } from '../vettr-engine.js';
import { ToolsInterface, VettingConfig } from '../types.js';

/** Mock client: `advisories` maps "name@version" to advisory IDs. Records every batch it receives. */
function mockClient(advisories: Record<string, string[]>): OsvClient & { batches: OsvQuery[][] } {
  const batches: OsvQuery[][] = [];
  return {
    batches,
    async queryBatch(queries) {
      batches.push(queries);
      return queries.map((q) => (advisories[`${q.name}@${q.version}`] ?? []).map((id) => ({ id })));
    },
  };
}

const failingClient: OsvClient = {
  async queryBatch() {
    throw new Error('connect ECONNREFUSED');
  },
};

describe('checkPackagesOnOsv', () => {
  it('separates MAL-* advisories from other advisories', async () => {
    const client = mockClient({ 'evil@1.0.0': ['MAL-2024-1', 'GHSA-xxxx'], 'old@2.0.0': ['GHSA-yyyy'] });
    const res = await checkPackagesOnOsv(
      [{ name: 'evil', version: '1.0.0' }, { name: 'old', version: '2.0.0' }, { name: 'ok', version: '1.0.0' }],
      { client },
    );
    assert.equal(res.source, 'osv');
    assert.equal(res.hits.length, 2);
    const evil = res.hits.find((h) => h.name === 'evil')!;
    assert.deepEqual(evil.malIds, ['MAL-2024-1']);
    assert.deepEqual(evil.otherIds, ['GHSA-xxxx']);
    const old = res.hits.find((h) => h.name === 'old')!;
    assert.deepEqual(old.malIds, []);
    assert.deepEqual(old.otherIds, ['GHSA-yyyy']);
  });

  it('chunks queries and de-duplicates them', async () => {
    const client = mockClient({});
    const queries = Array.from({ length: 5 }, (_, i) => ({ name: `p${i}`, version: '1.0.0' }));
    await checkPackagesOnOsv([...queries, { ...queries[0]! }], { client, chunkSize: 2 });
    assert.deepEqual(client.batches.map((b) => b.length), [2, 2, 1]);
  });

  it('never exceeds the OSV batch limit', () => {
    const parts = chunk(Array.from({ length: 2500 }, (_, i) => i), 99999);
    assert.deepEqual(parts.map((p) => p.length), [OSV_MAX_BATCH_SIZE, OSV_MAX_BATCH_SIZE, 500]);
  });

  it('makes no client call for an empty query list', async () => {
    const client = mockClient({});
    const res = await checkPackagesOnOsv([], { client });
    assert.equal(res.source, 'osv');
    assert.equal(client.batches.length, 0);
  });

  it('falls back to the built-in list when the client throws', async () => {
    const res = await checkPackagesOnOsv(
      [{ name: 'event-stream', version: '3.3.6' }, { name: 'left-pad', version: '1.3.0' }],
      { client: failingClient, fallbackNames: KNOWN_MALICIOUS_PACKAGES },
    );
    assert.equal(res.source, 'offline');
    assert.match(res.reason ?? '', /ECONNREFUSED/);
    assert.deepEqual(res.fallbackHits, [{ name: 'event-stream', version: '3.3.6' }]);
  });

  it('discards partial results when a later chunk fails', async () => {
    let calls = 0;
    const client: OsvClient = {
      async queryBatch(qs) {
        if (++calls === 2) throw new Error('boom');
        return qs.map(() => [{ id: 'MAL-1' }]);
      },
    };
    const res = await checkPackagesOnOsv(
      [{ name: 'a', version: '1.0.0' }, { name: 'b', version: '1.0.0' }],
      { client, chunkSize: 1 },
    );
    assert.equal(res.source, 'offline');
    assert.deepEqual(res.hits, []);
  });

  it('does not call the client in offline mode', async () => {
    const client = mockClient({});
    const res = await checkPackagesOnOsv([{ name: 'flatmap-stream', version: '0.1.1' }], {
      client,
      offline: true,
      fallbackNames: KNOWN_MALICIOUS_PACKAGES,
    });
    assert.equal(client.batches.length, 0);
    assert.equal(res.source, 'offline');
    assert.equal(res.fallbackHits.length, 1);
  });

  it('falls back when the client returns the wrong number of results', async () => {
    const client: OsvClient = { async queryBatch() { return []; } };
    const res = await checkPackagesOnOsv([{ name: 'a', version: '1.0.0' }], { client });
    assert.equal(res.source, 'offline');
  });
});

describe('createOsvClient (mock fetch)', () => {
  const ok = (body: unknown): FetchLike => async () => ({ ok: true, status: 200, text: async () => JSON.stringify(body) });

  it('posts npm package queries and parses results', async () => {
    let seen: { url: string; body: string } | undefined;
    const fetchImpl: FetchLike = async (url, init) => {
      seen = { url, body: init.body };
      return { ok: true, status: 200, text: async () => JSON.stringify({ results: [{ vulns: [{ id: 'MAL-1', modified: 'x' }] }, {}] }) };
    };
    const client = createOsvClient({ fetchImpl });
    const res = await client.queryBatch([{ name: 'a', version: '1.0.0' }, { name: 'b', version: '2.0.0' }]);
    assert.equal(seen?.url, 'https://api.osv.dev/v1/querybatch');
    assert.deepEqual(JSON.parse(seen!.body), {
      queries: [
        { package: { name: 'a', ecosystem: 'npm' }, version: '1.0.0' },
        { package: { name: 'b', ecosystem: 'npm' }, version: '2.0.0' },
      ],
    });
    assert.deepEqual(res, [[{ id: 'MAL-1' }], []]);
  });

  it('rejects on non-2xx and the check falls back offline', async () => {
    const fetchImpl: FetchLike = async () => ({ ok: false, status: 503, text: async () => '' });
    const res = await checkPackagesOnOsv([{ name: 'event-stream', version: '3.3.6' }], {
      client: createOsvClient({ fetchImpl }),
      fallbackNames: KNOWN_MALICIOUS_PACKAGES,
    });
    assert.equal(res.source, 'offline');
    assert.match(res.reason ?? '', /503/);
    assert.equal(res.fallbackHits.length, 1);
  });

  it('rejects malformed payloads', async () => {
    const client = createOsvClient({ fetchImpl: ok({ results: 'nope' }) });
    await assert.rejects(client.queryBatch([{ name: 'a', version: '1.0.0' }]));
  });

  it('aborts on timeout and falls back offline', async () => {
    const fetchImpl: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => reject(new Error('aborted')));
      });
    const res = await checkPackagesOnOsv([{ name: 'a', version: '1.0.0' }], {
      client: createOsvClient({ fetchImpl, timeoutMs: 20 }),
    });
    assert.equal(res.source, 'offline');
    assert.match(res.reason ?? '', /aborted/);
  });
});

describe('DependencyAnalyzer OSV integration', () => {
  const analyzer = new DependencyAnalyzer();

  it('flags MAL-* hits as CRITICAL and other advisories as INFO', async () => {
    const client = mockClient({ 'evil@1.0.0': ['MAL-2024-1'], 'old@2.0.0': ['CVE-2020-1'] });
    const result = await checkPackagesOnOsv(
      [{ name: 'evil', version: '1.0.0' }, { name: 'old', version: '2.0.0' }],
      { client },
    );
    const findings = analyzer.osvFindings(result, '/x/package-lock.json');
    const evil = findings.find((f) => f.message.includes('evil'))!;
    assert.equal(evil.severity, 'CRITICAL');
    assert.equal(evil.category, 'DEPENDENCY_RISK');
    assert.match(evil.message, /MAL-2024-1/);
    const old = findings.find((f) => f.message.includes('old'))!;
    assert.equal(old.severity, 'INFO');
    assert.ok(!findings.some((f) => f.severity === 'CRITICAL' && f.message.includes('old')));
  });

  it('flags built-in list packages CRITICAL when offline', async () => {
    const result = await checkPackagesOnOsv([{ name: 'event-stream', version: '3.3.6' }], {
      client: failingClient,
      fallbackNames: KNOWN_MALICIOUS_PACKAGES,
    });
    const findings = analyzer.osvFindings(result, 'f');
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, 'CRITICAL');
  });

  it('extracts versions from lockfile v3, v2 and v1 layouts', () => {
    const v3 = analyzer.extractLockfilePackages({
      packages: {
        '': { name: 'root', version: '1.0.0' },
        'node_modules/a': { version: '1.2.3', resolved: 'https://registry.npmjs.org/a/-/a-1.2.3.tgz' },
        'node_modules/a/node_modules/@s/b': { version: '2.0.0' },
        'node_modules/local': { version: '9.9.9', resolved: 'file:../local' },
        'node_modules/linked': { version: '1.0.0', link: true },
        'node_modules/alias': { name: 'real', version: '3.0.0' },
      },
    });
    assert.deepEqual(v3, [
      { name: 'a', version: '1.2.3' },
      { name: '@s/b', version: '2.0.0' },
      { name: 'real', version: '3.0.0' },
    ]);

    const v1 = analyzer.extractLockfilePackages({
      dependencies: {
        a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } },
        al: { version: 'npm:real@4.0.0' },
        gitdep: { version: 'github:x/y#abc', resolved: 'git+ssh://git@github.com/x/y.git' },
      },
    });
    assert.deepEqual(v1, [
      { name: 'a', version: '1.0.0' },
      { name: 'b', version: '2.0.0' },
      { name: 'real', version: '4.0.0' },
    ]);
  });

  it('extracts only exact versions from package.json', () => {
    const q = analyzer.extractManifestPackages({
      dependencies: { exact: '1.0.0', caret: '^1.0.0', tag: 'latest', git: 'github:a/b', eq: '=2.0.0' },
      devDependencies: { dev: '3.1.4', alias: 'npm:real@5.0.0' },
    });
    assert.deepEqual(q, [
      { name: 'exact', version: '1.0.0' },
      { name: 'eq', version: '2.0.0' },
      { name: 'dev', version: '3.1.4' },
      { name: 'real', version: '5.0.0' },
    ]);
  });
});

describe('VettrEngine with an injected OSV client', () => {
  const config: VettingConfig = {
    maxNetworkCalls: 5,
    allowedHosts: [],
    blockObfuscation: true,
    requireAuthor: false,
    maxRiskScore: 50,
    checkTyposquatting: false,
    maliciousPatternsRefreshHours: 24,
  };
  const fsStat = (s: import('node:fs').Stats) => ({
    isDirectory: () => s.isDirectory(),
    isFile: () => s.isFile(),
    isSymbolicLink: () => s.isSymbolicLink(),
  });
  const tools = {
    readFile: (p: string) => fs.readFile(p, 'utf-8'),
    readdir: (p: string) => fs.readdir(p),
    stat: async (p: string) => fsStat(await fs.stat(p)),
    lstat: async (p: string) => fsStat(await fs.lstat(p)),
    realpath: (p: string) => fs.realpath(p),
  } as unknown as ToolsInterface;

  let dir: string;
  before(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vettr-osv-'));
    await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 's', version: '1.0.0', dependencies: { evil: '1.0.0' } }));
    await fs.writeFile(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { '': {}, 'node_modules/evil': { version: '1.0.0' }, 'node_modules/transitive': { version: '2.0.0' } },
      }),
    );
  });
  after(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('flags MAL-* packages from manifest and lockfile in one batch', async () => {
    const client = mockClient({ 'evil@1.0.0': ['MAL-2025-9'], 'transitive@2.0.0': ['MAL-2025-10'] });
    const report = await new VettrEngine({ ...config }, { osvClient: client }).vetSkill(dir, tools);
    assert.equal(client.batches.length, 1);
    assert.equal(report.metadata.osv?.source, 'osv');
    assert.equal(report.metadata.osv?.queried, 2);
    const crit = report.findings.filter((f) => f.severity === 'CRITICAL' && f.message.includes('OSV'));
    assert.ok(crit.some((f) => f.file.endsWith('package.json')));
    assert.ok(crit.some((f) => f.file.endsWith('package-lock.json') && f.message.includes('transitive')));
  });

  it('does not crash when OSV is unreachable', async () => {
    const report = await new VettrEngine({ ...config }, { osvClient: failingClient }).vetSkill(dir, tools);
    assert.equal(report.metadata.osv?.source, 'offline');
    assert.ok(!report.findings.some((f) => f.message.includes('OSV')));
  });

  it('skips the client entirely when osvOffline is set', async () => {
    const client = mockClient({ 'evil@1.0.0': ['MAL-1'] });
    const report = await new VettrEngine({ ...config, osvOffline: true }, { osvClient: client }).vetSkill(dir, tools);
    assert.equal(client.batches.length, 0);
    assert.equal(report.metadata.osv?.source, 'offline');
  });
});

describe('OSV hardening', () => {
  const analyzer = new DependencyAnalyzer();
  const ok = (body: unknown): FetchLike => async () => ({ ok: true, status: 200, text: async () => JSON.stringify(body) });

  for (const [label, body] of [
    ['null result entry', { results: [null] }],
    ['non-array vulns', { results: [{ vulns: 'bad' }] }],
    ['null vuln element', { results: [{ vulns: [null] }] }],
    ['vuln without id', { results: [{ vulns: [{}] }] }],
    ['non-string next_page_token', { results: [{ next_page_token: 5 }] }],
  ] as const) {
    it(`falls back offline on malformed response: ${label}`, async () => {
      const res = await checkPackagesOnOsv([{ name: 'event-stream', version: '3.3.6' }], {
        client: createOsvClient({ fetchImpl: ok(body) }),
        fallbackNames: KNOWN_MALICIOUS_PACKAGES,
      });
      assert.equal(res.source, 'offline');
      assert.equal(res.fallbackHits.length, 1);
    });
  }

  it('treats an empty result object as no advisories', async () => {
    const res = await checkPackagesOnOsv([{ name: 'a', version: '1.0.0' }], {
      client: createOsvClient({ fetchImpl: ok({ results: [{}] }) }),
    });
    assert.equal(res.source, 'osv');
    assert.deepEqual(res.hits, []);
  });

  it('follows next_page_token only for slots that have one', async () => {
    const bodies: { queries: Record<string, unknown>[] }[] = [];
    const fetchImpl: FetchLike = async (_u, init) => {
      const body = JSON.parse(init.body) as { queries: Record<string, unknown>[] };
      bodies.push(body);
      const payload = bodies.length === 1
        ? { results: [{ vulns: [{ id: 'GHSA-1' }], next_page_token: 'tok' }, { vulns: [{ id: 'GHSA-2' }] }] }
        : { results: [{ vulns: [{ id: 'GHSA-1' }, { id: 'MAL-2025-1' }] }] };
      return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
    };
    const res = await checkPackagesOnOsv(
      [{ name: 'a', version: '1.0.0' }, { name: 'b', version: '1.0.0' }],
      { client: createOsvClient({ fetchImpl }) },
    );
    assert.equal(bodies.length, 2);
    assert.equal(bodies[1]!.queries.length, 1);
    assert.equal(bodies[1]!.queries[0]!.page_token, 'tok');
    assert.equal((bodies[1]!.queries[0]!.package as { name: string }).name, 'a');
    assert.equal(res.source, 'osv');
    const a = res.hits.find((h) => h.name === 'a')!;
    assert.deepEqual(a.malIds, ['MAL-2025-1']);
    assert.deepEqual(a.otherIds, ['GHSA-1']);
  });

  it('bounds pagination and falls back offline', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls++;
      return { ok: true, status: 200, text: async () => JSON.stringify({ results: [{ next_page_token: 't' }] }) };
    };
    const res = await checkPackagesOnOsv([{ name: 'a', version: '1.0.0' }], { client: createOsvClient({ fetchImpl }) });
    assert.equal(res.source, 'offline');
    assert.equal(calls, 10);
  });

  it('optionalDependencies spec overrides dependencies before the exact-version check', () => {
    assert.deepEqual(
      analyzer.extractManifestPackages({ dependencies: { widget: '1.0.0' }, optionalDependencies: { widget: '1.0.1' } }),
      [{ name: 'widget', version: '1.0.1' }],
    );
    assert.deepEqual(
      analyzer.extractManifestPackages({ dependencies: { widget: '1.0.0' }, optionalDependencies: { widget: '^1.0.1' } }),
      [],
    );
  });

  it('excludes lockfile entries declared as direct tarball URLs', () => {
    const q = analyzer.extractLockfilePackages({
      packages: {
        '': { dependencies: { tarball: 'https://example.com/tarball-1.0.0.tgz', normal: '^1.0.0', custom: '2.0.0' } },
        'node_modules/tarball': { version: '1.0.0', resolved: 'https://example.com/tarball-1.0.0.tgz' },
        'node_modules/normal': { version: '1.0.0', resolved: 'https://registry.npmjs.org/normal/-/normal-1.0.0.tgz' },
        'node_modules/custom': { version: '2.0.0', resolved: 'https://npm.corp.example/custom/-/custom-2.0.0.tgz' },
      },
    } as never);
    assert.deepEqual(q, [{ name: 'normal', version: '1.0.0' }, { name: 'custom', version: '2.0.0' }]);

    const viaManifest = analyzer.extractLockfilePackages(
      { dependencies: { tb: { version: '1.0.0', resolved: 'https://example.com/tb.tgz' }, ok: { version: '1.0.0' } } },
      { dependencies: { tb: 'https://example.com/tb.tgz', ok: '1.0.0' } },
    );
    assert.deepEqual(viaManifest, [{ name: 'ok', version: '1.0.0' }]);
  });

  it('scans a registry tarball that an override substituted for a declared URL', () => {
    const q = analyzer.extractLockfilePackages({
      packages: {
        '': { dependencies: { parent: '1.0.0' } },
        'node_modules/parent': { version: '1.0.0', dependencies: { widget: 'https://example.com/widget.tgz' } },
        'node_modules/widget': { version: '1.0.0', resolved: 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz' },
      },
    } as never);
    assert.deepEqual(q, [{ name: 'parent', version: '1.0.0' }, { name: 'widget', version: '1.0.0' }]);
  });

  it('uses the effective root spec when a name is in several dependency groups', () => {
    const lock = { packages: { 'node_modules/widget': { version: '1.0.0', resolved: 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz' } } };
    const q = analyzer.extractLockfilePackages(lock as never, {
      dependencies: { widget: 'https://example.com/widget.tgz' },
      devDependencies: { widget: '^1.0.0' },
    });
    assert.deepEqual(q, [{ name: 'widget', version: '1.0.0' }]);
  });

  it('treats git-* dist-tags as registry specs', () => {
    const q = analyzer.extractLockfilePackages(
      { packages: { 'node_modules/widget': { version: '1.0.0' } } } as never,
      { dependencies: { widget: 'git-next' } },
    );
    assert.deepEqual(q, [{ name: 'widget', version: '1.0.0' }]);
  });

  it('scans package.json when the lockfile is null', async () => {
    const d = await fs.mkdtemp(path.join(os.tmpdir(), 'vettr-osv-null-'));
    try {
      await fs.writeFile(path.join(d, 'package.json'), JSON.stringify({ name: 's', version: '1.0.0', dependencies: { real: '1.0.0' } }));
      await fs.writeFile(path.join(d, 'package-lock.json'), 'null');
      const client = mockClient({});
      const fsStat = (s: import('node:fs').Stats) => ({
        isDirectory: () => s.isDirectory(), isFile: () => s.isFile(), isSymbolicLink: () => s.isSymbolicLink(),
      });
      const tools = {
        readFile: (p: string) => fs.readFile(p, 'utf-8'),
        readdir: (p: string) => fs.readdir(p),
        stat: async (p: string) => fsStat(await fs.stat(p)),
        lstat: async (p: string) => fsStat(await fs.lstat(p)),
        realpath: (p: string) => fs.realpath(p),
      } as unknown as ToolsInterface;
      const cfg: VettingConfig = {
        maxNetworkCalls: 5, allowedHosts: [], blockObfuscation: true, requireAuthor: false,
        maxRiskScore: 50, checkTyposquatting: false, maliciousPatternsRefreshHours: 24,
      };
      await new VettrEngine(cfg, { osvClient: client }).vetSkill(d, tools);
      assert.deepEqual(client.batches.flat(), [{ name: 'real', version: '1.0.0' }]);
    } finally {
      await fs.rm(d, { recursive: true, force: true });
    }
  });
  it('only queries package.json, not example.package.json', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'vettr-osv-ex-'));
    try {
      await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 's', version: '1.0.0', dependencies: { real: '1.0.0' } }));
      await fs.writeFile(path.join(dir, 'example.package.json'), JSON.stringify({ dependencies: { sample: '9.9.9' } }));
      const client = mockClient({});
      const fsStat = (s: import('node:fs').Stats) => ({
        isDirectory: () => s.isDirectory(), isFile: () => s.isFile(), isSymbolicLink: () => s.isSymbolicLink(),
      });
      const tools = {
        readFile: (p: string) => fs.readFile(p, 'utf-8'),
        readdir: (p: string) => fs.readdir(p),
        stat: async (p: string) => fsStat(await fs.stat(p)),
        lstat: async (p: string) => fsStat(await fs.lstat(p)),
        realpath: (p: string) => fs.realpath(p),
      } as unknown as ToolsInterface;
      const cfg: VettingConfig = {
        maxNetworkCalls: 5, allowedHosts: [], blockObfuscation: true, requireAuthor: false,
        maxRiskScore: 50, checkTyposquatting: false, maliciousPatternsRefreshHours: 24,
      };
      await new VettrEngine(cfg, { osvClient: client }).vetSkill(dir, tools);
      assert.deepEqual(client.batches.flat(), [{ name: 'real', version: '1.0.0' }]);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});
