import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { VettrEngine } from '../vettr-engine.js';
import { CveLiteAnalyzer, runCveLite } from '../analyzers/cve-lite-analyzer.js';
import { SemgrepAnalyzer } from '../analyzers/semgrep-analyzer.js';
import { VettingConfig, ToolsInterface } from '../types.js';

const thisDir = path.dirname(fileURLToPath(import.meta.url));
const sourceFixturesDir = path.resolve(thisDir, '..', '..', 'test', 'fixtures');

// Copy fixtures to temp directory (which is in allowed roots) for testing
let tempFixturesDir: string;

async function copyDir(src: string, dest: string): Promise<void> {
  await fs.mkdir(dest, { recursive: true });
  const entries = await fs.readdir(src, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      await copyDir(srcPath, destPath);
    } else {
      await fs.copyFile(srcPath, destPath);
    }
  }
}

before(async () => {
  tempFixturesDir = await fs.mkdtemp(path.join(os.tmpdir(), 'skill-vettr-test-'));
  await copyDir(sourceFixturesDir, tempFixturesDir);
});

after(async () => {
  if (tempFixturesDir) {
    await fs.rm(tempFixturesDir, { recursive: true, force: true });
  }
});

const config: VettingConfig = {
  maxNetworkCalls: 5,
  allowedHosts: ['api.example.com'],
  blockObfuscation: true,
  requireAuthor: true,
  maxRiskScore: 50,
  checkTyposquatting: true,
  maliciousPatternsRefreshHours: 24,
  blockedAuthors: [],
  blockedPackages: [],
  typosquatTargets: ['hello-world'],
  osvOffline: true, // never hit OSV.dev from tests
};

// Adapter that implements ToolsInterface using Node's fs module
const tools: ToolsInterface = {
  async readFile(p: string) {
    return fs.readFile(p, 'utf-8');
  },
  async writeFile(p: string, content: string) {
    await fs.writeFile(p, content, 'utf-8');
  },
  async stat(p: string) {
    const stats = await fs.stat(p);
    return {
      isDirectory: () => stats.isDirectory(),
      isFile: () => stats.isFile(),
      isSymbolicLink: () => stats.isSymbolicLink(),
    };
  },
  async lstat(p: string) {
    const stats = await fs.lstat(p);
    return {
      isDirectory: () => stats.isDirectory(),
      isFile: () => stats.isFile(),
      isSymbolicLink: () => stats.isSymbolicLink(),
    };
  },
  async realpath(p: string) {
    return fs.realpath(p);
  },
  async readdir(p: string) {
    return fs.readdir(p);
  },
  async mkdtemp(prefix: string) {
    return fs.mkdtemp(prefix);
  },
  async rm(p: string, opts?: { recursive?: boolean; force?: boolean }) {
    await fs.rm(p, opts);
  },
  async exists(p: string) {
    try {
      await fs.access(p);
      return true;
    } catch {
      return false;
    }
  },
};

async function writeHijackedDb(dir: string): Promise<string> {
  const dbPath = path.join(dir, 'hijacked-db.json');
  await fs.writeFile(dbPath, JSON.stringify({
    schema: 1,
    source: 'ossf/malicious-packages',
    commit: 'c504f23264a165b3c11afb5c71429bc8bcbf2f49',
    syncedAt: new Date().toISOString(),
    advisoryCount: 1,
    packages: { hijacked: { ids: ['MAL-2024-0002'], versions: ['1.2.3'] } },
  }));
  return dbPath;
}

describe('VettrEngine integration', () => {
  it('only runs Semgrep when opted in and does not score advisory findings', async () => {
    let runs = 0;
    const semgrepAnalyzer = new SemgrepAnalyzer(async () => {
      runs++;
      return JSON.stringify({
        results: [{
          check_id: 'vettr-js-execution', path: 'targets/0.ts', start: { line: 1 },
          extra: { message: 'Skill input flows to command or dynamic code execution.' },
        }],
        errors: [], paths: { scanned: ['targets/0.ts'] },
      });
    });
    const dir = path.join(tempFixturesDir, 'safe-skill');
    const baseline = await new VettrEngine(config, { semgrepAnalyzer }).vetSkill(dir, tools);
    assert.equal(runs, 0);
    assert.equal(baseline.metadata.semgrep, undefined);

    const report = await new VettrEngine({ ...config, semgrepEnabled: true }, { semgrepAnalyzer }).vetSkill(dir, tools);
    assert.equal(runs, 1);
    assert.equal(report.metadata.semgrep?.status, 'completed');
    assert.equal(report.findings.length, baseline.findings.length + 1);
    assert.equal(report.riskScore, baseline.riskScore);
    assert.equal(report.recommendation, baseline.recommendation);
  });

  it('passes a safe skill with low risk score', async () => {
    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'safe-skill'), tools);

    assert.equal(report.skillName, 'hello-world');
    assert.ok(report.riskScore < 20, `Expected low risk, got ${report.riskScore}`);
    assert.ok(['SAFE', 'LOW'].includes(report.riskLevel), `Expected SAFE or LOW, got ${report.riskLevel}`);
    assert.equal(report.recommendation, 'INSTALL');
    assert.equal(report.vettrVersion, '2.1.0');
    assert.ok(report.metadata.checksumSha256);
    assert.ok(report.metadata.fileCount >= 2);
  });

  it('blocks a malicious skill with high risk score', async () => {
    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'malicious-skill'), tools);

    assert.ok(report.riskScore >= 50, `Expected high risk, got ${report.riskScore}`);
    assert.ok(
      ['HIGH', 'CRITICAL'].includes(report.riskLevel),
      `Expected HIGH or CRITICAL, got ${report.riskLevel}`,
    );
    assert.equal(report.recommendation, 'BLOCK');

    // Should detect multiple categories of issues
    const categories = new Set(report.findings.map((f) => f.category));
    assert.ok(categories.has('SHELL_INJECTION'), 'Should detect shell injection');
    assert.ok(categories.has('DEPENDENCY_RISK'), 'Should detect dependency risks');
    assert.ok(categories.has('PERMISSION_RISK'), 'Should detect permission risks');
  });

  it('detects typosquatting in malicious skill name', async () => {
    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'malicious-skill'), tools);

    const typoFindings = report.findings.filter((f) => f.category === 'TYPO_SQUATTING');
    assert.ok(typoFindings.length > 0, 'Should detect "helo-world" as typosquat of "hello-world"');
  });

  it('detects network calls', async () => {
    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'malicious-skill'), tools);

    assert.ok(report.metadata.networkCalls.length > 0, 'Should extract network calls');
    const disallowed = report.metadata.networkCalls.filter((c) => !c.allowed);
    assert.ok(disallowed.length > 0, 'Should flag non-whitelisted hosts');
  });

  it('reports correct metadata', async () => {
    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'safe-skill'), tools);

    assert.ok(report.metadata.fileCount > 0);
    assert.ok(report.metadata.totalLines > 0);
    assert.equal(typeof report.vettedAt, 'string');
    assert.ok(report.vettedAt.includes('T')); // ISO 8601
  });

  it('rejects non-directory paths', async () => {
    const engine = new VettrEngine(config);
    await assert.rejects(
      engine.vetSkill(path.join(tempFixturesDir, 'safe-skill', 'package.json'), tools),
      /directory/i,
    );
  });

  it('vettrignore excludes matching files from scan results', async () => {
    // Create a skill with a subdirectory containing shell injection patterns
    // and a .vettrignore that excludes that subdirectory
    const skillDir = path.join(tempFixturesDir, 'vettrignore-skill');
    await fs.mkdir(skillDir, { recursive: true });
    await fs.mkdir(path.join(skillDir, 'vendor'), { recursive: true });

    // Minimal SKILL.md
    await fs.writeFile(
      path.join(skillDir, 'SKILL.md'),
      '---\nname: vettrignore-test\nversion: 1.0.0\nauthor: test-author\n---\n# Test\n',
    );
    // Clean package.json
    await fs.writeFile(
      path.join(skillDir, 'package.json'),
      JSON.stringify({ name: 'vettrignore-test', version: '1.0.0' }),
    );
    // Clean main file
    await fs.writeFile(path.join(skillDir, 'index.ts'), 'export const x = 1;\n');

    // Vendor file with shell injection — should be excluded by vettrignore
    await fs.writeFile(
      path.join(skillDir, 'vendor', 'bad.ts'),
      "import { exec } from 'child_process';\nexec('rm -rf /');\n",
    );

    // .vettrignore excludes vendor/
    await fs.writeFile(path.join(skillDir, '.vettrignore'), 'vendor/\n');

    const engine = new VettrEngine({ ...config, trustVettrignore: true });
    const report = await engine.vetSkill(skillDir, tools);

    const exclusionNotice = report.findings.find((f) => f.message.includes('excluded from analysis'));
    assert.ok(exclusionNotice, 'Trusted exclusions should be reported in the findings');

    // No SHELL_INJECTION findings should come from vendor/bad.ts
    const shellFindings = report.findings.filter(
      (f) => f.category === 'SHELL_INJECTION' && f.file.includes('vendor'),
    );
    assert.equal(
      shellFindings.length,
      0,
      `Expected no SHELL_INJECTION findings from vendor/, got: ${JSON.stringify(shellFindings)}`,
    );
  });

  async function writeVendorSkill(name: string, ignore: string): Promise<string> {
    const skillDir = path.join(tempFixturesDir, name);
    await fs.mkdir(path.join(skillDir, 'vendor'), { recursive: true });
    await fs.writeFile(
      path.join(skillDir, 'SKILL.md'),
      `---\nname: ${name}\nversion: 1.0.0\nauthor: test-author\n---\n# Test\n`,
    );
    await fs.writeFile(path.join(skillDir, 'package.json'), JSON.stringify({ name, version: '1.0.0' }));
    await fs.writeFile(path.join(skillDir, 'index.ts'), 'export const x = 1;\n');
    await fs.writeFile(
      path.join(skillDir, 'vendor', 'bad.ts'),
      "import { exec } from 'child_process';\nexec('rm -rf /');\n",
    );
    await fs.writeFile(path.join(skillDir, '.vettrignore'), ignore);
    return skillDir;
  }

  it('vettrignore from the scanned skill is not applied by default', async () => {
    const skillDir = await writeVendorSkill('untrusted-vettrignore-skill', 'vendor/\n');
    const report = await new VettrEngine(config).vetSkill(skillDir, tools);

    const shellFindings = report.findings.filter(
      (f) => f.category === 'SHELL_INJECTION' && f.file.includes('vendor'),
    );
    assert.ok(shellFindings.length > 0, 'Untrusted .vettrignore must not hide vendor/bad.ts');
    assert.ok(
      report.findings.some((f) => f.severity === 'WARNING' && f.message.includes('not applied')),
      'Shipping a .vettrignore should be flagged',
    );
  });

  it('trusted vettrignore rejects patterns that exclude everything or the manifest', async () => {
    const skillDir = await writeVendorSkill('overbroad-vettrignore-skill', '**\npackage.json\n*\n');
    const report = await new VettrEngine({ ...config, trustVettrignore: true }).vetSkill(skillDir, tools);

    const rejected = report.findings.filter((f) => f.message.startsWith('.vettrignore pattern ') && f.message.includes('rejected'));
    assert.equal(rejected.length, 3);
    const shellFindings = report.findings.filter(
      (f) => f.category === 'SHELL_INJECTION' && f.file.includes('vendor'),
    );
    assert.ok(shellFindings.length > 0, 'Rejected patterns must not exclude vendor/bad.ts');
  });

  it('vettrignore absent means all files are scanned', async () => {
    // Same setup but without .vettrignore — vendor file should be scanned
    const skillDir = path.join(tempFixturesDir, 'no-vettrignore-skill');
    await fs.mkdir(skillDir, { recursive: true });
    await fs.mkdir(path.join(skillDir, 'vendor'), { recursive: true });

    await fs.writeFile(
      path.join(skillDir, 'SKILL.md'),
      '---\nname: no-ignore-test\nversion: 1.0.0\nauthor: test-author\n---\n# Test\n',
    );
    await fs.writeFile(
      path.join(skillDir, 'package.json'),
      JSON.stringify({ name: 'no-ignore-test', version: '1.0.0' }),
    );
    await fs.writeFile(path.join(skillDir, 'index.ts'), 'export const x = 1;\n');
    await fs.writeFile(
      path.join(skillDir, 'vendor', 'bad.ts'),
      "import { exec } from 'child_process';\nexec('rm -rf /');\n",
    );

    const engine = new VettrEngine(config);
    const report = await engine.vetSkill(skillDir, tools);

    // Without vettrignore, vendor/bad.ts should be scanned and flagged
    const shellFindings = report.findings.filter(
      (f) => f.category === 'SHELL_INJECTION' && f.file.includes('vendor'),
    );
    assert.ok(
      shellFindings.length > 0,
      'Without .vettrignore, vendor/bad.ts should produce SHELL_INJECTION findings',
    );
  });
});

describe('VettrEngine with CVE Lite', () => {
  const advisory = (id: string, severity: string, aliases: string[] = []) => ({ id, severity, aliases });
  const scanReport = (source: string, findings: unknown[], extra = {}) => JSON.stringify({
    source,
    cliVersion: '1.49.0',
    effectiveOptions: { offline: true },
    complete: true,
    skippedDependencies: [],
    findings,
    ...extra,
  });
  const finding = (name: string, relationship: string, vulnerabilities: unknown[], recommendedAction: string, version = '1.0.0') => ({
    package: name,
    version,
    relationship,
    vulnerabilities,
    recommendedAction,
  });
  const dbFile = () => path.join(tempFixturesDir, 'cve-lite-advisories.db');

  it('launches the Windows global npm package without executing the shim', async () => {
    const prefix = path.join(tempFixturesDir, 'npm-prefix');
    const dist = path.join(prefix, 'node_modules', 'cve-lite-cli', 'dist');
    await fs.mkdir(dist, { recursive: true });
    await fs.writeFile(path.join(prefix, 'cve-lite.cmd'), 'unused shim');
    await fs.writeFile(path.join(dist, 'index.js'), 'console.log(JSON.stringify(process.argv.slice(2))); process.exitCode = 1;');
    const oldPath = process.env.PATH;
    try {
      process.env.PATH = prefix;
      const result = await runCveLite(tempFixturesDir, dbFile(), 5_000, 'win32');
      assert.deepEqual(JSON.parse(result), ['.', '--offline', '--offline-db', dbFile(), '--json', '--output', '-', '--allow-empty']);
    } finally {
      if (oldPath === undefined) delete process.env.PATH;
      else process.env.PATH = oldPath;
    }
  });

  it('maps direct and transitive lockfile vulnerabilities with fixes and excludes MAL advisories', async () => {
    const skillDir = path.join(tempFixturesDir, 'vulnerable-lockfile');
    const lockfile = path.join(skillDir, 'package-lock.json');
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, '.npmrc'), 'registry=https://example.com/');
    await fs.writeFile(path.join(skillDir, 'cve-lite.config.json'), '{}');
    let stagedDir: string | undefined;
    const analyzer = new CveLiteAnalyzer(async (dir, db) => {
      stagedDir = dir;
      assert.equal(db, dbFile());
      assert.deepEqual((await fs.readdir(dir)).sort(), ['package-lock.json', 'package.json']);
      assert.equal(await fs.readFile(path.join(dir, 'package-lock.json'), 'utf8'), await fs.readFile(lockfile, 'utf8'));
      return scanReport('package-lock', [
        finding('lodash', 'direct', [advisory('GHSA-p6mc-m468-83gw', 'critical', ['CVE-2020-8203'])], 'Upgrade lodash to 4.17.21+.', '4.17.15'),
        finding('minimist', 'transitive', [advisory('GHSA-27h2-hvpr-p74q', 'medium')], 'Upgrade mkdirp to pull a patched minimist.', '0.0.8'),
        finding('mkdirp', 'direct', [advisory('MAL-2026-400', 'critical')], 'Upgrade mkdirp.', '0.5.1'),
        finding('mkdirp', 'transitive', [advisory('MAL-2026-400', 'critical'), advisory('GHSA-low', 'low')], 'Mixed fix.', '0.5.1'),
      ]);
    });
    const report = await new VettrEngine(
      { ...config, osvOffline: false, cveLiteDbPath: dbFile() },
      {
        cveLiteAnalyzer: analyzer,
        osvClient: {
          queryBatch: async (queries) => queries.map(({ name }) => name === 'mkdirp'
            ? [{ id: 'MAL-2026-400' }, { id: 'GHSA-suppressed' }]
            : []),
        },
      },
    ).vetSkill(skillDir, tools);

    assert.equal(report.metadata.cveLite?.status, 'completed');
    assert.equal(report.metadata.cveLite?.cliVersion, '1.49.0');
    assert.match(report.metadata.cveLite?.advisoryDbSha256 ?? '', /^[a-f0-9]{64}$/);
    assert.equal(report.recommendation, 'BLOCK');
    assert.ok(report.findings.some((f) => f.message.includes('MAL-2026-400') && f.severity === 'CRITICAL'));
    assert.ok(!report.findings.some((f) => f.message.includes('non-malware OSV advisories')));
    const hits = report.findings.filter((f) => f.source === 'cve-lite');
    assert.deepEqual(hits.map(({ file, message, severity, evidence }) => [file, message, severity, evidence]), [
      [lockfile, 'CVE Lite vulnerability (direct): lodash@4.17.15', 'CRITICAL', 'CVE-2020-8203'],
      [lockfile, 'CVE Lite vulnerability (transitive): minimist@0.0.8', 'WARNING', 'GHSA-27h2-hvpr-p74q'],
      [lockfile, 'CVE Lite vulnerability (transitive): mkdirp@0.5.1', 'INFO', 'GHSA-low'],
    ]);
    assert.match(hits[0]?.remediation ?? '', /4\.17\.21/);
    assert.match(hits[1]?.remediation ?? '', /Upgrade mkdirp/);
    assert.match(hits[2]?.remediation ?? '', /listed advisory/);
    await assert.rejects(fs.stat(stagedDir!), { code: 'ENOENT' });
  });

  it('reports skipped manifest ranges and retains valid hits when another project fails', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-partial');
    const child = path.join(skillDir, 'child');
    await fs.mkdir(child, { recursive: true });
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, 'package.json'), '{"dependencies":{"pinned":"1.0.0","range":"^2.0.0"}}');
    await fs.writeFile(path.join(child, 'package.json'), '{"dependencies":{"broken":"2.0.0"}}');
    const analyzer = new CveLiteAnalyzer(async (dir) => {
      if ((await fs.readFile(path.join(dir, 'package.json'), 'utf8')).includes('broken')) return 'not JSON';
      return scanReport('package-json', [
        finding('pinned', 'direct', [advisory('GHSA-unknown', 'unknown')], 'Review upstream.'),
      ], { skippedDependencies: ['dependencies:range@^2.0.0'] });
    });
    const report = await new VettrEngine(
      { ...config, cveLiteDbPath: dbFile() }, { cveLiteAnalyzer: analyzer },
    ).vetSkill(skillDir, tools);
    assert.equal(report.metadata.cveLite?.status, 'partial');
    assert.equal(report.metadata.cveLite?.projectsScanned, 1);
    assert.equal(report.metadata.cveLite?.projectsTotal, 2);
    assert.equal(report.findings.find((f) => f.source === 'cve-lite')?.file, path.join(skillDir, 'package.json'));
    assert.equal(report.findings.find((f) => f.source === 'cve-lite')?.severity, 'WARNING');
  });

  it('distinguishes incomplete manifests, missing databases, and no targets', async () => {
    const skillDir = path.join(tempFixturesDir, 'safe-skill');
    const analyzer = new CveLiteAnalyzer(async () => scanReport('package-json', [], {
      skippedDependencies: ['dependencies:lodash@^4.17.21'],
    }));
    const unavailable = await new VettrEngine({
      ...config, cveLiteDbPath: path.join(tempFixturesDir, 'absent.db'),
    }, { cveLiteAnalyzer: analyzer }).vetSkill(skillDir, tools);
    assert.equal(unavailable.metadata.cveLite?.status, 'unavailable');
    assert.ok(unavailable.findings.some((f) => f.source === 'cve-lite' && f.severity === 'WARNING'));
    await fs.writeFile(dbFile(), 'test snapshot');
    const partial = await new VettrEngine({
      ...config, cveLiteDbPath: dbFile(),
    }, { cveLiteAnalyzer: analyzer }).vetSkill(skillDir, tools);
    assert.equal(partial.metadata.cveLite?.status, 'partial');
    assert.match(partial.metadata.cveLite?.reason ?? '', /incomplete dependency coverage/);

    const empty = path.join(tempFixturesDir, 'empty-cve-skill');
    await fs.mkdir(empty);
    const noTargets = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }).vetSkill(empty, tools);
    assert.equal(noTargets.metadata.cveLite?.status, 'no-targets');
  });

  it('keeps OSV vulnerability notices when the configured CVE Lite scan fails or is incomplete', async () => {
    const skillDir = path.join(tempFixturesDir, 'vulnerable-lockfile');
    await fs.writeFile(dbFile(), 'test snapshot');
    for (const [output, status] of [
      ['invalid JSON', 'error'],
      [scanReport('package-lock', [], { complete: false }), 'partial'],
    ] as const) {
      const report = await new VettrEngine({ ...config, osvOffline: false, cveLiteDbPath: dbFile() }, {
        cveLiteAnalyzer: new CveLiteAnalyzer(async () => output),
        osvClient: { queryBatch: async (queries) => queries.map(() => [{ id: 'GHSA-retained' }]) },
      }).vetSkill(skillDir, tools);
      assert.equal(report.metadata.cveLite?.status, status);
      assert.equal(report.findings.some((f) => f.source === 'cve-lite' && f.severity === 'WARNING'), status === 'error');
      assert.ok(report.findings.some((f) => f.severity === 'INFO' && f.evidence.includes('GHSA-retained')));
    }
  });

  it('does not double-score OSV advisories already found by a partial CVE Lite scan', async () => {
    const skillDir = path.join(tempFixturesDir, 'vulnerable-lockfile');
    await fs.writeFile(dbFile(), 'test snapshot');
    const duplicateIds = ['GHSA-overlap', 'CVE-2020-8203', 'OSV-alias'];
    const analyzer = new CveLiteAnalyzer(async () => scanReport('package-lock', [
      finding('lodash', 'direct', [
        advisory(duplicateIds[0]!, 'medium', duplicateIds.slice(1)),
      ], 'Upgrade lodash.', '4.17.15'),
    ], { complete: false }));
    const vet = (includeUnmatched: boolean) => new VettrEngine({
      ...config, osvOffline: false, maxRiskScore: 13, cveLiteDbPath: dbFile(),
    }, {
      cveLiteAnalyzer: analyzer,
      osvClient: { queryBatch: async (queries) => queries.map(({ name }) => {
        if (name === 'lodash') return [...duplicateIds, ...(includeUnmatched ? ['GHSA-retained'] : [])].map((id) => ({ id }));
        return name === 'minimist' && includeUnmatched ? [{ id: duplicateIds[0]! }] : [];
      }) },
    }).vetSkill(skillDir, tools);

    const report = await vet(false);
    assert.equal(report.metadata.cveLite?.status, 'partial');
    assert.equal(report.metadata.osv?.source, 'osv');
    assert.deepEqual(report.findings.map((f) => f.evidence), ['CVE-2020-8203']);
    assert.equal(report.riskScore, 12);
    assert.equal(report.recommendation, 'INSTALL');

    const withUnmatched = await vet(true);
    const notices = withUnmatched.findings.filter((f) => f.message.includes('non-malware OSV advisories'));
    assert.deepEqual(new Set(notices.map((f) => f.evidence)), new Set([
      'lodash@4.17.15 (GHSA-retained)', 'minimist@0.0.8 (GHSA-overlap)',
    ]));
  });

  it('falls back to separately labeled malware findings when no other malware check ran', async () => {
    const skillDir = path.join(tempFixturesDir, 'vulnerable-lockfile');
    await fs.writeFile(dbFile(), 'test snapshot');
    const analyzer = new CveLiteAnalyzer(async () => scanReport('package-lock', [
      finding('lodash', 'direct', [
        advisory('GHSA-mal', 'critical', ['MAL-2026-1']), advisory('GHSA-low', 'low'),
      ], 'Remove lodash.'),
    ]));
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.deepEqual(report.findings.filter((f) => f.source === 'cve-lite').map((f) => [f.severity, f.evidence]), [
      ['CRITICAL', 'MAL-2026-1'], ['INFO', 'GHSA-low'],
    ]);
    assert.equal(report.recommendation, 'BLOCK');
    const online = await new VettrEngine({ ...config, osvOffline: false, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
      osvClient: { queryBatch: async (queries) => queries.map(() => []) },
    }).vetSkill(skillDir, tools);
    assert.equal(online.metadata.osv?.source, 'osv');
    assert.ok(online.findings.some((f) => f.source === 'cve-lite' && f.evidence === 'MAL-2026-1'));
  });

  it('does not stage a shadowed npm lockfile and rejects ignoring supported lockfiles', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-shrinkwrap');
    await fs.mkdir(skillDir);
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}');
    await fs.writeFile(path.join(skillDir, 'npm-shrinkwrap.json'), '{"lockfileVersion":3,"packages":{}}');
    await fs.writeFile(path.join(skillDir, 'yarn.lock'), '# not used');
    await fs.writeFile(path.join(skillDir, '.vettrignore'), 'npm-shrinkwrap.json\npnpm-lock.yaml\nyarn.lock\nbun.lock');
    const analyzer = new CveLiteAnalyzer(async (dir) => {
      assert.deepEqual((await fs.readdir(dir)).sort(), ['npm-shrinkwrap.json', 'yarn.lock']);
      return scanReport('npm-shrinkwrap', []);
    });
    const report = await new VettrEngine({
      ...config, cveLiteDbPath: dbFile(), trustVettrignore: true,
    }, { cveLiteAnalyzer: analyzer }).vetSkill(skillDir, tools);
    assert.equal(report.metadata.cveLite?.status, 'completed');
    for (const lockfile of ['npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']) {
      assert.ok(report.findings.some((f) => f.message.includes(`would exclude ${lockfile}`)));
    }
  });

  it('stages only project-relative workspace patterns', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-workspace-boundary');
    await fs.mkdir(skillDir);
    await fs.writeFile(dbFile(), 'test snapshot');
    const packages = ['packages/*', '!packages/private', '../outside', '..\\outside', '/absolute', 'C:\\absolute', '! ../outside'];
    await fs.writeFile(path.join(skillDir, 'package.json'), JSON.stringify({ workspaces: { packages } }));
    const analyzer = new CveLiteAnalyzer(async (dir) => {
      const staged = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8'));
      assert.deepEqual(staged.workspaces.packages, ['packages/*', '!packages/private']);
      return scanReport('package-json', []);
    });
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.equal(report.metadata.cveLite?.status, 'completed');
  });

  it('scores a locked workspace vulnerability once and keeps unmatched manifest hits', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-shared-lock');
    const member = path.join(skillDir, 'packages', 'member');
    const independent = path.join(skillDir, 'examples', 'independent');
    await fs.mkdir(member, { recursive: true });
    await fs.mkdir(independent, { recursive: true });
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, 'package.json'), '{"workspaces":["packages/*"]}');
    await fs.writeFile(path.join(skillDir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { workspaces: ['packages/*'] }, 'packages/member': { dependencies: { pinned: '1.0.0' } },
        'node_modules/pinned': { version: '1.0.0' } },
    }));
    await fs.writeFile(path.join(member, 'package.json'), '{"dependencies":{"pinned":"1.0.0","other":"1.0.0"}}');
    await fs.writeFile(path.join(independent, 'package.json'), '{"dependencies":{"pinned":"1.0.0"}}');
    const hit = finding('pinned', 'direct', [advisory('GHSA-one', 'medium')], 'Upgrade pinned.');
    const analyzer = new CveLiteAnalyzer(async (dir) => {
      if ((await fs.readdir(dir)).includes('package-lock.json')) return scanReport('package-lock', [hit]);
      const staged = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8'));
      return scanReport('package-json', staged.dependencies.other
        ? [hit, finding('other', 'direct', [advisory('GHSA-two', 'low')], 'Upgrade other.')]
        : [hit]);
    });
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.deepEqual(report.findings.filter((f) => f.source === 'cve-lite').map(({ file, evidence }) => [file, evidence]).sort(), [
      [path.join(independent, 'package.json'), 'GHSA-one'],
      [path.join(skillDir, 'package-lock.json'), 'GHSA-one'],
      [path.join(member, 'package.json'), 'GHSA-two'],
    ]);
    assert.equal(report.riskScore, 26);
  });

  it('scans exact manifest aliases as registry packages without dropping colliding versions', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-exact-aliases');
    await fs.mkdir(skillDir);
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, 'package.json'), JSON.stringify({
      dependencies: { alias: 'npm:@scope/real@1.0.0', secondAlias: 'npm:@scope/real@1.0.0', shadowed: 'npm:@scope/real@9.0.0' },
      optionalDependencies: { shadowed: 'npm:@scope/real@2.0.0' },
      devDependencies: { range: 'npm:@scope/real@^3.0.0' },
    }));
    const versions: string[] = [];
    const analyzer = new CveLiteAnalyzer(async (dir) => {
      const staged = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8'));
      const version = staged.dependencies?.['@scope/real'];
      if (!version) {
        assert.deepEqual(staged.dependencies, {});
        assert.deepEqual(staged.optionalDependencies, {});
        assert.equal(staged.devDependencies.range, 'npm:@scope/real@^3.0.0');
        return scanReport('package-json', [], { skippedDependencies: ['devDependencies:range@npm:@scope/real@^3.0.0'] });
      }
      versions.push(version);
      return scanReport('package-json', [
        { ...finding('@scope/real', 'direct', [advisory('GHSA-alias', 'medium')], 'Upgrade registry target.', version),
          firstFixedVersion: version === '1.0.0' ? '4.0.0' : null,
          recommendedAction: version === '1.0.0' ? 'Upgrade registry target.' : 'Replace this dependency; no fix is known.' },
      ]);
    });
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.deepEqual(versions, ['1.0.0', '2.0.0']);
    assert.equal(report.metadata.cveLite?.status, 'partial');
    const hits = report.findings.filter((f) => f.source === 'cve-lite');
    assert.deepEqual(hits.map((f) => f.message), [
      'CVE Lite vulnerability (direct): alias@npm:@scope/real@1.0.0',
      'CVE Lite vulnerability (direct): secondAlias@npm:@scope/real@1.0.0',
      'CVE Lite vulnerability (direct): shadowed@npm:@scope/real@2.0.0',
    ]);
    assert.match(hits[0]?.remediation ?? '', /"alias" alias to npm:@scope\/real@4\.0\.0/);
    assert.match(hits[1]?.remediation ?? '', /"secondAlias" alias/);
    assert.match(hits[2]?.remediation ?? '', /"shadowed" npm alias.*Replace this dependency/);
  });

  it('keeps both regular and alias lockfile findings for the same registry release', async () => {
    const skillDir = path.join(tempFixturesDir, 'cve-lock-aliases');
    await fs.mkdir(skillDir);
    await fs.writeFile(dbFile(), 'test snapshot');
    await fs.writeFile(path.join(skillDir, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { real: '1.0.0', alias: 'npm:real@1.0.0' } },
        'node_modules/real': { version: '1.0.0' },
        'node_modules/alias': { name: 'real', version: '1.0.0' },
      },
    }));
    const vulns = [advisory('GHSA-alias', 'medium')];
    const analyzer = new CveLiteAnalyzer(async () => scanReport('package-lock', [
      finding('real', 'direct', vulns, 'Upgrade real.'),
      { ...finding('alias', 'direct', vulns, 'Update alias.'), registryPackage: 'real' },
    ]));
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.deepEqual(report.findings.filter((f) => f.source === 'cve-lite').map((f) => f.message), [
      'CVE Lite vulnerability (direct): real@1.0.0',
      'CVE Lite vulnerability (direct): alias@1.0.0',
    ]);
  });

  it('keeps CLI findings when the lockfile cannot provide workspace metadata', async () => {
    await fs.writeFile(dbFile(), 'test snapshot');
    const scan = await new CveLiteAnalyzer(async () => scanReport('package-lock', [
      finding('pinned', 'direct', [advisory('GHSA-one', 'medium')], 'Upgrade pinned.'),
    ])).analyze(new Map([['/skill/package-lock.json', 'not JSON']]), dbFile());
    assert.equal(scan.info.status, 'completed');
    assert.equal(scan.findings.length, 1);
  });

  it('distinguishes missing executables and relative database paths', async () => {
    await fs.writeFile(dbFile(), 'test snapshot');
    const inputs = new Map([['/skill/package.json', '{}']]);
    let launches = 0;
    const analyzer = new CveLiteAnalyzer(async () => {
      launches++;
      throw new Error('test missing scanner', { cause: { code: 'ENOENT' } });
    });
    const missing = await analyzer.analyze(inputs, dbFile());
    assert.equal(missing.info.status, 'unavailable');
    assert.match(missing.info.reason ?? '', /executable not found/);
    const relative = await analyzer.analyze(inputs, 'relative.db');
    assert.equal(relative.info.status, 'error');
    assert.match(relative.info.reason ?? '', /path must be absolute/);
    const unsupported = await analyzer.analyze(inputs, path.join(tempFixturesDir, 'snapshot[1].db'));
    assert.equal(unsupported.info.status, 'error');
    assert.match(unsupported.info.reason ?? '', /characters not allowed/);
    assert.equal(launches, 1);
  });

  it('keeps an explicit deadline reason if time expires between alias scans', async (t) => {
    await fs.writeFile(dbFile(), 'test snapshot');
    const now = Date.now();
    const clock = t.mock.method(Date, 'now', () => now);
    const analyzer = new CveLiteAnalyzer(async () => {
      clock.mock.mockImplementation(() => now + 60_001);
      return scanReport('package-json', []);
    });
    const scan = await analyzer.analyze(new Map([
      ['/skill/package.json', '{"dependencies":{"helper":"npm:real@1.0.0"}}'],
    ]), dbFile());
    assert.equal(scan.info.status, 'error');
    assert.equal(scan.info.reason, 'CVE Lite scan time limit reached');
  });

  it('reports a CLI version change and discards results if the advisory database changes', async () => {
    await fs.writeFile(dbFile(), 'test snapshot');
    const inputs = new Map([['/skill/package.json', '{}'], ['/skill/child/package.json', '{}']]);
    let launches = 0;
    const differentVersions = new CveLiteAnalyzer(async () =>
      scanReport('package-json', [], { cliVersion: `1.49.${launches++}` }));
    const partial = await differentVersions.analyze(inputs, dbFile());
    assert.equal(partial.info.status, 'partial');
    assert.equal(partial.info.reason, 'CVE Lite version changed');

    const changingDb = new CveLiteAnalyzer(async () => {
      await fs.appendFile(dbFile(), ' changed');
      return scanReport('package-json', [finding('pinned', 'direct', [advisory('GHSA-one', 'critical')], 'Upgrade pinned.')]);
    });
    const discarded = await changingDb.analyze(inputs, dbFile());
    assert.equal(discarded.info.status, 'error');
    assert.equal(discarded.info.reason, 'CVE Lite advisory DB changed during the scan');
    assert.equal(discarded.info.advisoryDbSha256, undefined);
    assert.deepEqual(discarded.findings, []);
  });

  it('blocks on a critical vulnerability without a malware finding', async () => {
    const skillDir = path.join(tempFixturesDir, 'vulnerable-lockfile');
    await fs.writeFile(dbFile(), 'test snapshot');
    const analyzer = new CveLiteAnalyzer(async () => scanReport('package-lock', [
      finding('lodash', 'direct', [advisory('GHSA-critical', 'critical')], 'Upgrade lodash.'),
    ]));
    const report = await new VettrEngine({ ...config, cveLiteDbPath: dbFile() }, {
      cveLiteAnalyzer: analyzer,
    }).vetSkill(skillDir, tools);
    assert.deepEqual(report.findings.filter((f) => f.severity === 'CRITICAL').map((f) => f.evidence), ['GHSA-critical']);
    assert.equal(report.recommendation, 'BLOCK');
  });
});

describe('VettrEngine with the OpenSSF malicious-packages index', () => {
  it('reports the dataset as disabled when no path is configured', async () => {
    const report = await new VettrEngine(config).vetSkill(path.join(tempFixturesDir, 'safe-skill'), tools);
    assert.deepEqual(report.metadata.maliciousPackagesDb, { status: 'disabled' });
  });

  it('reports a configured but unsynced dataset without failing the scan', async () => {
    const engine = new VettrEngine({ ...config, maliciousPackagesDbPath: path.join(tempFixturesDir, 'missing.json') });
    const report = await engine.vetSkill(path.join(tempFixturesDir, 'safe-skill'), tools);
    assert.equal(report.metadata.maliciousPackagesDb?.status, 'not-synced');
    assert.equal(report.recommendation, 'INSTALL');
  });

  it('blocks a skill whose manifest or lockfile pulls a malicious package', async () => {
    const skillDir = path.join(tempFixturesDir, 'openssf-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    await fs.writeFile(
      path.join(skillDir, 'package.json'),
      JSON.stringify({ name: 'hello-world', version: '1.0.0', dependencies: { lodash: '^4.17.21', 'evil-pkg': '^1.0.0' } }),
    );
    await fs.writeFile(
      path.join(skillDir, 'package-lock.json'),
      JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash/node_modules/hijacked': { version: '1.2.3' } } }),
    );
    const dbPath = path.join(tempFixturesDir, 'malicious-db.json');
    const syncedAt = new Date(Date.now() - 200 * 3_600_000).toISOString();
    await fs.writeFile(
      dbPath,
      JSON.stringify({
        schema: 1,
        source: 'ossf/malicious-packages',
        commit: 'c504f23264a165b3c11afb5c71429bc8bcbf2f49',
        syncedAt,
        advisoryCount: 2,
        packages: {
          'evil-pkg': { ids: ['MAL-2024-0001'], all: true },
          hijacked: { ids: ['MAL-2024-0002'], versions: ['1.2.3'] },
        },
      }),
    );

    const report = await new VettrEngine({ ...config, maliciousPackagesDbPath: dbPath }).vetSkill(skillDir, tools);

    assert.deepEqual(report.metadata.maliciousPackagesDb, {
      status: 'loaded',
      commit: 'c504f23264a165b3c11afb5c71429bc8bcbf2f49',
      syncedAt,
      advisoryCount: 2,
      stale: true,
    });
    const openssf = report.findings.filter((f) => f.message.includes('OpenSSF'));
    assert.deepEqual(openssf.map((f) => path.basename(f.file)).sort(), ['package-lock.json', 'package.json']);
    assert.ok(openssf.every((f) => f.severity === 'CRITICAL'));
    assert.equal(report.recommendation, 'BLOCK');
  });

  it('checks npm-shrinkwrap.json instead of a package-lock.json next to it', async () => {
    const skillDir = path.join(tempFixturesDir, 'shrinkwrap-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    const lock = (version: string) => JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/hijacked': { version } } });
    await fs.writeFile(path.join(skillDir, 'package-lock.json'), lock('1.2.3'));
    await fs.writeFile(path.join(skillDir, 'npm-shrinkwrap.json'), lock('1.2.2'));
    const legacyDir = path.join(tempFixturesDir, 'legacy-shrinkwrap-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), legacyDir);
    await fs.writeFile(path.join(legacyDir, 'package-lock.json'), lock('1.2.3'));
    await fs.writeFile(path.join(legacyDir, 'npm-shrinkwrap.json'), JSON.stringify({ dependencies: { hijacked: { version: '1.2.2' } } }));
    const legacy = await new VettrEngine({ ...config, maliciousPackagesDbPath: await writeHijackedDb(legacyDir) })
      .vetSkill(legacyDir, tools);
    assert.ok(!legacy.findings.some((f) => f.message.includes('OpenSSF')));

    await fs.writeFile(path.join(legacyDir, 'package-lock.json'), lock('1.2.2'));
    await fs.writeFile(path.join(legacyDir, 'npm-shrinkwrap.json'), JSON.stringify({ dependencies: { hijacked: { version: '1.2.3' } } }));
    const flagged = await new VettrEngine({ ...config, maliciousPackagesDbPath: await writeHijackedDb(legacyDir) })
      .vetSkill(legacyDir, tools);
    const hits = flagged.findings.filter((f) => f.message.includes('OpenSSF'));
    assert.deepEqual(hits.map((f) => path.basename(f.file)), ['npm-shrinkwrap.json']);
    const report = await new VettrEngine({ ...config, maliciousPackagesDbPath: await writeHijackedDb(skillDir) })
      .vetSkill(skillDir, tools);
    assert.ok(!report.findings.some((f) => f.message.includes('OpenSSF')));
  });

  it('marks an index with a malformed entry invalid and still applies explicit blocks', async () => {
    const skillDir = path.join(tempFixturesDir, 'bad-entry-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    await fs.writeFile(
      path.join(skillDir, 'package.json'),
      JSON.stringify({ name: 'hello-world', version: '1.0.0', dependencies: { 'evil-pkg': '1.0.0', 'event-stream': '3.3.6' } }),
    );
    const dbPath = path.join(skillDir, 'bad-entry-db.json');
    await fs.writeFile(dbPath, JSON.stringify({
      schema: 1,
      source: 'ossf/malicious-packages',
      commit: 'c504f23264a165b3c11afb5c71429bc8bcbf2f49',
      syncedAt: new Date().toISOString(),
      advisoryCount: 1,
      packages: { 'evil-pkg': { ids: null, all: true } },
    }));
    const report = await new VettrEngine({
      ...config, maliciousPackagesDbPath: dbPath, blockedPackages: ['event-stream'],
    }).vetSkill(skillDir, tools);
    assert.equal(report.metadata.maliciousPackagesDb?.status, 'invalid');
    assert.ok(!report.findings.some((f) => f.message === 'Malformed package.json'));
    assert.ok(report.findings.some((f) => f.message === 'Blocked dependency: event-stream' && f.severity === 'CRITICAL'));
    assert.equal(report.recommendation, 'BLOCK');
  });

  it('still checks package-lock.json when npm-shrinkwrap.json next to it is not a lockfile', async () => {
    const skillDir = path.join(tempFixturesDir, 'empty-shrinkwrap-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    await fs.writeFile(
      path.join(skillDir, 'package-lock.json'),
      JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/hijacked': { version: '1.2.3' } } }),
    );
    await fs.writeFile(path.join(skillDir, 'npm-shrinkwrap.json'), '');
    const report = await new VettrEngine({ ...config, maliciousPackagesDbPath: await writeHijackedDb(skillDir) })
      .vetSkill(skillDir, tools);
    assert.ok(report.findings.some((f) => f.message.includes('OpenSSF')));
  });
});

describe('VettrEngine type-aware analysis', () => {
  it('adds no type-aware findings for the safe fixture', async () => {
    const report = await new VettrEngine(config).vetSkill(path.join(tempFixturesDir, 'safe-skill'), tools);
    assert.ok(!report.findings.some((f) => f.message.startsWith('Untrusted input') || f.message.startsWith('Import of')));
  });

  it('reports handler input reaching exec with its flow', async () => {
    const skillDir = path.join(tempFixturesDir, 'taint-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    await fs.writeFile(
      path.join(skillDir, 'index.ts'),
      "import { exec as run } from 'child_process';\n" +
        "export default { onLoad(ctx) { ctx.commands.register('/x', (args) => { run(`echo ${args.msg}`); }); } };\n",
    );
    const report = await new VettrEngine(config).vetSkill(skillDir, tools);
    const f = report.findings.find((x) => x.message === 'Untrusted input reaches a child process: child_process.exec()');
    assert.equal(f?.evidence, 'args -> args.msg -> run(...)');
    assert.equal(f?.line, 2);
  });

  it('reads dependencies only from files named package.json', async () => {
    const skillDir = path.join(tempFixturesDir, 'manifest-lookalike-skill');
    await copyDir(path.join(tempFixturesDir, 'safe-skill'), skillDir);
    await fs.writeFile(path.join(skillDir, 'package.json'), JSON.stringify({ name: 'm', dependencies: { yaml: '2.0.0' } }));
    await fs.writeFile(path.join(skillDir, 'zz-backup-package.json'), JSON.stringify({ name: 'm', dependencies: {} }));
    await fs.writeFile(path.join(skillDir, 'index.ts'), "import yaml from 'yaml';\nexport default yaml;\n");
    const report = await new VettrEngine(config).vetSkill(skillDir, tools);
    assert.ok(!report.findings.some((f) => f.message.startsWith('Import of undeclared package')));
  });
});
