import path from 'node:path';
import crypto from 'node:crypto';
import YAML from 'yaml';

import {
  VettingReport,
  VettingConfig,
  SkillManifest,
  Finding,
  FindingCategory,
  MaliciousPackagesDbInfo,
  OsvScanInfo,
  NetworkCall,
  ToolsInterface,
} from './types.js';
import { AstAnalyzer } from './analyzers/ast-analyzer.js';
import { CVE_LITE_INPUTS, CveLiteAnalyzer } from './analyzers/cve-lite-analyzer.js';
import { PatternAnalyzer } from './analyzers/pattern-analyzer.js';
import { SemgrepAnalyzer } from './analyzers/semgrep-analyzer.js';
import { MetadataAnalyzer } from './analyzers/metadata-analyzer.js';
import { DependencyAnalyzer } from './analyzers/dependency-analyzer.js';
import { OsvCheckResult, OsvClient, OsvQuery, checkPackagesOnOsv } from './utils/osv-client.js';
import { CodeFile, RootManifest, TypeAwareAnalyzer } from './analyzers/type-aware-analyzer.js';
import { sanitisePath, getAllowedRoots, truncateEvidence } from './utils/sanitise.js';
import { parseVettrignore, isExcluded } from './utils/vettrignore.js';
import { MaliciousPackagesIndex, indexAgeHours, loadMaliciousPackagesIndex } from './utils/malicious-db.js';

const VERSION = '2.1.0';
const DEFAULT_MALICIOUS_DB_MAX_AGE_HOURS = 168;
const LOCKFILE_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);

const TEXT_EXTENSIONS = new Set([
  '.ts', '.js', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx',
  '.json', '.md', '.yaml', '.yml', '.txt',
]);

const CODE_EXTENSIONS = new Set(['.ts', '.js', '.mjs', '.cjs', '.mts', '.cts', '.jsx', '.tsx']);
const DEFAULT_TYPE_AWARE_MAX_FILES = 200;
const DEFAULT_TYPE_AWARE_MAX_BYTES = 2_000_000;

const CATEGORY_WEIGHTS: Record<FindingCategory, number> = {
  PROMPT_INJECTION: 1.5,
  CODE_OBFUSCATION: 1.5,
  SHELL_INJECTION: 1.3,
  PERMISSION_RISK: 1.0,
  NETWORK_RISK: 0.5,
  DEPENDENCY_RISK: 1.2,
  TYPO_SQUATTING: 1.0,
  PATH_TRAVERSAL: 0.8,
};

export class VettrEngine {
  private config: VettingConfig;
  private astAnalyzer: AstAnalyzer;
  private cveLiteAnalyzer: CveLiteAnalyzer;
  private patternAnalyzer: PatternAnalyzer;
  private metadataAnalyzer: MetadataAnalyzer;
  private dependencyAnalyzer: DependencyAnalyzer;
  private typeAwareAnalyzer: TypeAwareAnalyzer;
  private semgrepAnalyzer: SemgrepAnalyzer;

  private osvClient?: OsvClient;

  constructor(config: VettingConfig, deps: {
    osvClient?: OsvClient;
    semgrepAnalyzer?: SemgrepAnalyzer;
    cveLiteAnalyzer?: CveLiteAnalyzer;
  } = {}) {
    this.config = config;
    this.osvClient = deps.osvClient;
    this.astAnalyzer = new AstAnalyzer();
    this.cveLiteAnalyzer = deps.cveLiteAnalyzer ?? new CveLiteAnalyzer();
    this.patternAnalyzer = new PatternAnalyzer();
    this.metadataAnalyzer = new MetadataAnalyzer();
    this.dependencyAnalyzer = new DependencyAnalyzer();
    this.typeAwareAnalyzer = new TypeAwareAnalyzer();
    this.semgrepAnalyzer = deps.semgrepAnalyzer ?? new SemgrepAnalyzer();
  }

  async vetSkill(skillPath: string, tools: ToolsInterface): Promise<VettingReport> {
    const resolvedPath = sanitisePath(skillPath, getAllowedRoots({ allowCwd: this.config.allowCwd }));

    const stats = await tools.stat(resolvedPath);
    if (!stats.isDirectory()) {
      throw new Error('Skill path must be a directory');
    }

    // Initialise AST analyser (loads WASM grammars)
    await this.astAnalyzer.init();
    const { db: maliciousDb, info: maliciousDbInfo } = await this.loadMaliciousDb();

    const findings: Finding[] = [];
    let fileCount = 0;
    let totalLines = 0;
    const networkCalls: NetworkCall[] = [];
    let manifest: SkillManifest = { name: 'unknown', version: '0.0.0' };

    // A .vettrignore inside the scanned skill is controlled by the skill's author,
    // so it is only honoured when the caller opts in with trustVettrignore.
    const { patterns: ignorePatterns, findings: ignoreFindings } =
      await this.loadVettrignore(resolvedPath, tools);
    findings.push(...ignoreFindings);

    const excludedPaths: string[] = [];
    const files = await this.collectFiles(resolvedPath, tools, undefined, ignorePatterns, excludedPaths);
    const activeShrinkwrapDirs = new Set<string>();
    for (const file of files) {
      if (path.basename(file) !== 'npm-shrinkwrap.json') continue;
      try {
        const lock = JSON.parse(await tools.readFile(file)) as Record<string, unknown> | null;
        // npm 4 shrinkwraps have no lockfileVersion, only a dependencies tree.
        const isLockfile = !!lock && typeof lock === 'object' && (typeof lock.lockfileVersion === 'number' ||
          (!!lock.dependencies && typeof lock.dependencies === 'object'));
        if (isLockfile) {
          activeShrinkwrapDirs.add(path.dirname(file));
        }
      } catch {
        // An unreadable or invalid shrinkwrap does not replace package-lock.json.
      }
    }
    if (excludedPaths.length > 0) {
      findings.push({
        id: crypto.randomBytes(8).toString('hex'),
        severity: 'WARNING',
        category: 'PERMISSION_RISK',
        message: `${excludedPaths.length} path(s) excluded from analysis by a trusted .vettrignore`,
        file: path.join(resolvedPath, '.vettrignore'),
        evidence: excludedPaths.slice(0, 10).join(', '),
      });
    }

    const osvQueriesByFile = new Map<string, OsvQuery[]>();
    const cveLiteInputs = new Map<string, string>();
    const cveLiteDbPath = this.config.cveLiteDbPath;
    const pendingLockfiles: { file: string; lock: Record<string, never> }[] = [];
    const codeFiles: CodeFile[] = [];
    const manifests: Record<string, RootManifest> = {};

    for (const file of files) {
      if (file.includes('node_modules')) continue;

      const ext = path.extname(file).toLowerCase();

      // Skip binary files
      const basename = path.basename(file);
      const cveLiteInput = cveLiteDbPath && CVE_LITE_INPUTS.has(basename);
      if (!TEXT_EXTENSIONS.has(ext) && !cveLiteInput) continue;

      let content: string;
      try {
        content = await tools.readFile(file);
      } catch {
        continue;
      }
      if (cveLiteInput
          && !(basename === 'package-lock.json' && activeShrinkwrapDirs.has(path.dirname(file)))) {
        cveLiteInputs.set(file, content);
      }

      if (!TEXT_EXTENSIONS.has(ext)) continue;

      fileCount++;
      totalLines += content.split('\n').length;

      if (!CODE_EXTENSIONS.has(ext)) {
        findings.push(...this.patternAnalyzer.analyze(file, content, false));
      }

      // Code files: AST analysis + regex for non-structural patterns
      if (CODE_EXTENSIONS.has(ext)) {
        codeFiles.push({ path: file, content });
        const astFindings = this.astAnalyzer.analyze(file, content, ext);
        findings.push(...astFindings);

        const regexFindings = this.patternAnalyzer.analyze(file, content);
        findings.push(...regexFindings);

        // Extract network calls via AST
        const calls = this.astAnalyzer.extractNetworkCalls(file, content, ext);
        for (const call of calls) {
          const allowed = this.isHostAllowed(call.url);
          networkCalls.push({ url: call.url, file, line: call.line, allowed });

          if (!allowed) {
            findings.push({
              id: crypto.randomBytes(8).toString('hex'),
              severity: 'WARNING',
              category: 'NETWORK_RISK',
              message: 'Network call to non-whitelisted host',
              file,
              line: call.line,
              evidence: truncateEvidence(call.url),
            });
          }
        }
      }

      // package.json
      if (file.endsWith('package.json')) {
        try {
          const pkg = JSON.parse(content) as Record<string, unknown>;
          if (pkg && typeof pkg === 'object' && path.basename(file) === 'package.json') {
            manifests[path.dirname(file)] = pkg as RootManifest;
          }
          const depFindings = this.dependencyAnalyzer.analyze(pkg, resolvedPath, this.config, maliciousDb);
          findings.push(...depFindings);
          // Only the real manifest is installed; e.g. example.package.json is not.
          if (path.basename(file) === 'package.json') {
            osvQueriesByFile.set(file, this.dependencyAnalyzer.extractManifestPackages(pkg));
          }
        } catch {
          findings.push({
            id: crypto.randomBytes(8).toString('hex'),
            severity: 'WARNING',
            category: 'CODE_OBFUSCATION',
            message: 'Malformed package.json',
            file,
            evidence: truncateEvidence(content, 50),
          });
        }
      }

      // npm ignores package-lock.json when a valid npm-shrinkwrap.json sits next to it.
      const shadowedLock = path.basename(file) === 'package-lock.json' &&
        activeShrinkwrapDirs.has(path.dirname(file));
      if (LOCKFILE_NAMES.has(path.basename(file)) && !shadowedLock) {
        try {
          const lock = JSON.parse(content) as Record<string, never>;
          if (lock && typeof lock === 'object' && !Array.isArray(lock)) {
            if (maliciousDb) findings.push(...this.dependencyAnalyzer.analyzeLockfile(lock, file, maliciousDb));
            pendingLockfiles.push({ file, lock });
          }
        } catch {
          // A malformed lockfile has nothing to check; npm would refuse it too.
        }
      }

      // SKILL.md (case-insensitive for Windows compatibility)
      if (file.toLowerCase().endsWith('skill.md')) {
        manifest = this.parseSkillManifest(content, file, findings);
        const metaFindings = this.metadataAnalyzer.analyze(manifest, resolvedPath, this.config);
        findings.push(...metaFindings);
      }
    }

    // Resolved after the loop so the sibling package.json is known whatever the file order.
    for (const { file, lock } of pendingLockfiles) {
      const sibling = manifests[path.dirname(file)] as Parameters<DependencyAnalyzer['extractLockfilePackages']>[1];
      osvQueriesByFile.set(file, this.dependencyAnalyzer.extractLockfilePackages(lock, sibling));
      if (path.basename(file) === 'package-lock.json') {
        cveLiteInputs.delete(path.join(path.dirname(file), 'npm-shrinkwrap.json'));
      }
    }
    const { result: osvResult, info: osvInfo } = await this.checkOsv([...osvQueriesByFile.values()].flat());
    const osvMalware = new Map(osvResult.hits.filter((hit) => hit.malIds.length)
      .map((hit) => [`${hit.name}@${hit.version}`, new Set(hit.malIds)]));
    const cveLite = cveLiteDbPath ? await this.cveLiteAnalyzer.analyze(
      cveLiteInputs, cveLiteDbPath, (name, version) => osvMalware.get(`${name}@${version}`),
    ) : undefined;
    const cveLiteStatus = cveLite?.info.status;
    this.addOsvFindings(osvResult, osvQueriesByFile, findings,
      cveLiteStatus === 'completed', cveLite?.advisoriesByPackageVersion);
    findings.push(...(cveLite?.findings ?? []));
    if (cveLiteStatus === 'unavailable' || cveLiteStatus === 'error') {
      findings.push({
        id: crypto.randomBytes(8).toString('hex'),
        severity: 'WARNING',
        category: 'DEPENDENCY_RISK',
        source: 'cve-lite',
        message: 'Configured CVE Lite scan did not run successfully',
        file: resolvedPath,
        evidence: cveLite?.info.reason ?? cveLiteStatus,
      });
    }

    findings.push(...this.typeAwareAnalyzer.analyze({
      rootDir: resolvedPath,
      codeFiles,
      allFiles: files,
      manifests,
      maxFiles: this.config.typeAwareMaxFiles ?? DEFAULT_TYPE_AWARE_MAX_FILES,
      maxBytes: this.config.typeAwareMaxBytes ?? DEFAULT_TYPE_AWARE_MAX_BYTES,
    }));

    const riskScore = this.calculateRiskScore(findings, networkCalls);
    const riskLevel = this.getRiskLevel(riskScore);
    const checksumSha256 = await this.calculateChecksum(files, tools, resolvedPath);
    const semgrep = this.config.semgrepEnabled === true
      ? await this.semgrepAnalyzer.analyze(files, tools)
      : undefined;

    return {
      skillName: manifest.name || path.basename(resolvedPath),
      riskScore,
      riskLevel,
      findings: this.deduplicateFindings([...findings, ...(semgrep?.findings ?? [])]),
      metadata: {
        authorVerified: !findings.some(
          (f) => f.category === 'PERMISSION_RISK' && f.message.includes('author'),
        ),
        hasExternalDeps: findings.some((f) => f.category === 'DEPENDENCY_RISK'),
        networkCalls,
        fileCount,
        totalLines,
        checksumSha256,
        maliciousPackagesDb: maliciousDbInfo,
        osv: osvInfo,
        ...(cveLite && { cveLite: cveLite.info }),
        ...(semgrep && { semgrep: semgrep.info }),
      },
      recommendation: this.getRecommendation(riskScore, findings),
      vettedAt: new Date().toISOString(),
      vettrVersion: VERSION,
    };
  }

  private async checkOsv(all: OsvQuery[]): Promise<{ result: OsvCheckResult; info: OsvScanInfo }> {
    const offline = this.config.osvOffline === true || process.env.SKILL_VETTR_OFFLINE === '1';
    const result = await checkPackagesOnOsv(all, {
      client: this.osvClient,
      offline,
    });
    return {
      result,
      info: {
        source: result.source,
        queried: new Set(all.map((q) => `${q.name}@${q.version}`)).size,
        ...(result.reason ? { reason: truncateEvidence(result.reason, 200) } : {}),
      },
    };
  }

  private addOsvFindings(
    result: OsvCheckResult, queriesByFile: Map<string, OsvQuery[]>, findings: Finding[], cveLiteCompleted: boolean,
    advisoriesByPackageVersion?: ReadonlyMap<string, ReadonlySet<string>>,
  ): void {
    for (const [file, queries] of queriesByFile) {
      const keys = new Set(queries.map((q) => `${q.name}@${q.version}`));
      const inFile = (h: OsvQuery) => keys.has(`${h.name}@${h.version}`);
      findings.push(...this.dependencyAnalyzer.osvFindings({
        ...result,
        hits: result.hits.filter(inFile).map((hit) => {
          if (cveLiteCompleted) return { ...hit, otherIds: [] };
          const reported = advisoriesByPackageVersion?.get(`${hit.name}@${hit.version}`);
          return reported ? { ...hit, otherIds: hit.otherIds.filter((id) => !reported.has(id)) } : hit;
        }),
      }, file));
    }
  }

  private async loadMaliciousDb(): Promise<{ db: MaliciousPackagesIndex | null; info: MaliciousPackagesDbInfo }> {
    const dbPath = this.config.maliciousPackagesDbPath;
    if (!dbPath) return { db: null, info: { status: 'disabled' } };
    try {
      const db = await loadMaliciousPackagesIndex(dbPath);
      if (!db) return { db: null, info: { status: 'not-synced' } };
      const maxAge = this.config.maliciousPackagesMaxAgeHours ?? DEFAULT_MALICIOUS_DB_MAX_AGE_HOURS;
      return {
        db,
        info: {
          status: 'loaded',
          commit: db.commit,
          syncedAt: db.syncedAt,
          advisoryCount: db.advisoryCount,
          stale: indexAgeHours(db) > maxAge,
        },
      };
    } catch (err) {
      return {
        db: null,
        info: { status: 'invalid', error: truncateEvidence(err instanceof Error ? err.message : String(err), 200) },
      };
    }
  }

  private async collectFiles(
    dir: string,
    tools: ToolsInterface,
    rootDir?: string,
    ignorePatterns?: string[],
    excludedPaths?: string[],
  ): Promise<string[]> {
    const results: string[] = [];
    const entries = await tools.readdir(dir);
    const effectiveRoot = rootDir ?? dir;

    for (const entry of entries) {
      if (entry === '.git' || entry === 'node_modules') continue;

      const fullPath = path.join(dir, entry);

      try {
        // Use lstat to detect symlinks without following them
        const stats = await tools.lstat(fullPath);

        // Skip symlinks entirely to prevent escape attacks
        if (stats.isSymbolicLink()) {
          continue;
        }

        // Verify path stays within root directory (defense in depth)
        // Use case-insensitive comparison on Windows
        const realPath = await tools.realpath(fullPath);
        const realRoot = await tools.realpath(effectiveRoot);
        const isWindows = process.platform === 'win32';
        const normalizedRealPath = isWindows ? realPath.toLowerCase() : realPath;
        const normalizedRealRoot = isWindows ? realRoot.toLowerCase() : realRoot;
        if (
          !normalizedRealPath.startsWith(normalizedRealRoot + path.sep) &&
          normalizedRealPath !== normalizedRealRoot
        ) {
          continue;
        }

        // Check vettrignore exclusion
        const relativePath = path.relative(effectiveRoot, fullPath);
        if (ignorePatterns && ignorePatterns.length > 0 && isExcluded(relativePath, ignorePatterns)) {
          excludedPaths?.push(relativePath);
          continue;
        }

        if (stats.isDirectory()) {
          const subFiles = await this.collectFiles(fullPath, tools, effectiveRoot, ignorePatterns, excludedPaths);
          results.push(...subFiles);
        } else if (stats.isFile()) {
          results.push(fullPath);
        }
      } catch {
        // Skip inaccessible paths
      }
    }

    return results;
  }

  private async loadVettrignore(
    skillPath: string,
    tools: ToolsInterface,
  ): Promise<{ patterns: string[]; findings: Finding[] }> {
    const ignorePath = path.join(skillPath, '.vettrignore');
    const findings: Finding[] = [];

    try {
      const content = await tools.readFile(ignorePath);

      if (this.config.trustVettrignore !== true) {
        findings.push({
          id: crypto.randomBytes(8).toString('hex'),
          severity: 'WARNING',
          category: 'PERMISSION_RISK',
          message:
            'Scanned skill ships a .vettrignore; it was not applied because exclusions supplied by the scanned skill are untrusted (set trustVettrignore to honour it)',
          file: ignorePath,
          evidence: truncateEvidence(content),
        });
        return { patterns: [], findings };
      }

      const result = parseVettrignore(content);
      const patterns: string[] = [];

      for (const warning of result.warnings) {
        findings.push({
          id: crypto.randomBytes(8).toString('hex'),
          severity: 'INFO',
          category: 'PERMISSION_RISK',
          message: `.vettrignore warning: ${warning}`,
          file: ignorePath,
          evidence: warning,
        });
      }

      for (const pattern of result.patterns) {
        const reason = rejectIgnorePattern(pattern);
        if (reason) {
          findings.push({
            id: crypto.randomBytes(8).toString('hex'),
            severity: 'WARNING',
            category: 'PERMISSION_RISK',
            message: `.vettrignore pattern "${truncateEvidence(pattern, 40)}" rejected: ${reason}`,
            file: ignorePath,
            evidence: truncateEvidence(pattern),
          });
        } else {
          patterns.push(pattern);
        }
      }

      return { patterns, findings };
    } catch {
      // .vettrignore missing or unreadable — scan everything
      // Only add a finding if the file exists but is unreadable
      try {
        await tools.stat(ignorePath);
        // File exists but readFile failed — unreadable
        findings.push({
          id: crypto.randomBytes(8).toString('hex'),
          severity: 'INFO',
          category: 'PERMISSION_RISK',
          message: 'Unreadable .vettrignore file; scanning all files',
          file: ignorePath,
          evidence: 'File exists but could not be read',
        });
      } catch {
        // File doesn't exist — no finding needed
      }

      return { patterns: [], findings };
    }
  }

  private parseSkillManifest(content: string, file: string, findings: Finding[]): SkillManifest {
    const match = content.match(/^---\n([\s\S]+?)\n---/);

    if (!match?.[1]) {
      findings.push({
        id: crypto.randomBytes(8).toString('hex'),
        severity: 'INFO',
        category: 'PERMISSION_RISK',
        message: 'No YAML frontmatter found in SKILL.md',
        file,
        evidence: 'Missing --- delimiters',
      });
      return { name: 'unknown', version: '0.0.0' };
    }

    try {
      const parsed = YAML.parse(match[1]) as Record<string, unknown>;
      return {
        name: typeof parsed['name'] === 'string' ? parsed['name'] : 'unknown',
        version: typeof parsed['version'] === 'string' ? parsed['version'] : '0.0.0',
        author: typeof parsed['author'] === 'string' ? parsed['author'] : undefined,
        description: typeof parsed['description'] === 'string' ? parsed['description'] : undefined,
        tools: Array.isArray(parsed['tools']) ? (parsed['tools'] as string[]) : undefined,
        permissions: Array.isArray(parsed['permissions'])
          ? (parsed['permissions'] as string[])
          : undefined,
      };
    } catch (err) {
      findings.push({
        id: crypto.randomBytes(8).toString('hex'),
        severity: 'WARNING',
        category: 'CODE_OBFUSCATION',
        message: 'Invalid YAML in SKILL.md frontmatter',
        file,
        evidence: err instanceof Error ? err.message : 'Parse error',
      });
      return { name: 'unknown', version: '0.0.0' };
    }
  }

  private isHostAllowed(url: string): boolean {
    try {
      const parsed = new URL(url);
      return this.config.allowedHosts.includes(parsed.hostname);
    } catch {
      return false;
    }
  }

  private calculateRiskScore(findings: Finding[], networkCalls: NetworkCall[]): number {
    let score = 0;

    for (const f of findings) {
      const categoryWeight = CATEGORY_WEIGHTS[f.category] ?? 1.0;
      switch (f.severity) {
        case 'CRITICAL':
          score += 25 * categoryWeight;
          break;
        case 'WARNING':
          score += 10 * categoryWeight;
          break;
        case 'INFO':
          score += 2 * categoryWeight;
          break;
      }
    }

    const disallowedCalls = networkCalls.filter((c) => !c.allowed).length;
    score += disallowedCalls * 5;

    const excessCalls = Math.max(0, networkCalls.length - this.config.maxNetworkCalls);
    score += excessCalls * 3;

    return Math.min(100, Math.round(score));
  }

  private getRiskLevel(score: number): VettingReport['riskLevel'] {
    if (score === 0) return 'SAFE';
    if (score < 20) return 'LOW';
    if (score < 40) return 'MEDIUM';
    if (score < 70) return 'HIGH';
    return 'CRITICAL';
  }

  private getRecommendation(
    score: number,
    findings: Finding[],
  ): VettingReport['recommendation'] {
    const hasCritical = findings.some((f) => f.severity === 'CRITICAL');
    if (hasCritical || score >= this.config.maxRiskScore) {
      return 'BLOCK';
    }

    if (score > 20) {
      return 'REVIEW';
    }

    return 'INSTALL';
  }

  private deduplicateFindings(findings: Finding[]): Finding[] {
    const seen = new Set<string>();
    return findings.filter((f) => {
      const key = `${f.category}:${f.message}:${f.file}:${f.line ?? ''}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  private async calculateChecksum(
    files: string[],
    tools: ToolsInterface,
    rootDir: string,
  ): Promise<string> {
    const hash = crypto.createHash('sha256');
    // Use relative paths for stable checksums across machines
    const relativeFiles = files.map((f) => path.relative(rootDir, f));
    const sortedFiles = [...relativeFiles].sort();

    for (const relFile of sortedFiles) {
      const absFile = path.join(rootDir, relFile);
      try {
        const content = await tools.readFile(absFile);
        // Hash relative path (not absolute) for machine-independent checksums
        hash.update(relFile);
        hash.update(content);
      } catch {
        // Skip unreadable files
      }
    }

    return hash.digest('hex');
  }
}

const PROTECTED_SCAN_FILES = ['SKILL.md', 'skill.md', ...CVE_LITE_INPUTS];
const OVERBROAD_PATTERNS = new Set(['', '*', '**', '**/*', '*/', '**/', '.', './', '/']);

function rejectIgnorePattern(pattern: string): string | null {
  const normalised = pattern.trim().replace(/^\.?\//, '');
  if (OVERBROAD_PATTERNS.has(normalised) || /^\*+\/?$/.test(normalised)) {
    return 'pattern would exclude the whole skill';
  }
  if (normalised.includes('..')) {
    return 'pattern contains a parent-directory reference';
  }
  const protectedHit = PROTECTED_SCAN_FILES.find((file) => isExcluded(file, [pattern]));
  if (protectedHit) {
    return `pattern would exclude ${protectedHit}, which is always scanned`;
  }
  return null;
}
