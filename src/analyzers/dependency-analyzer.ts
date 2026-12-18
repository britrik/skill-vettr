import { Finding, VettingConfig } from '../types.js';
import semver from 'semver';
import { OsvCheckResult, OsvQuery } from '../utils/osv-client.js';
import { generateFindingId, truncateEvidence } from '../utils/sanitise.js';
import {
  MaliciousMatch,
  MaliciousPackagesIndex,
  matchDeclaredDependency,
  matchExactVersion,
} from '../utils/malicious-db.js';

interface PackageJson {
  name?: string;
  version?: string;
  dependencies?: Record<string, string> | null;
  devDependencies?: Record<string, string> | null;
  optionalDependencies?: Record<string, string> | null;
  scripts?: Record<string, string> | null;
}

interface LockfileEntry {
  name?: string;
  version?: string;
  resolved?: string;
  link?: boolean;
  dependencies?: Record<string, LockfileEntry> | null;
}

interface PackageLock {
  packages?: Record<string, LockfileEntry> | null;
  dependencies?: Record<string, LockfileEntry> | null;
}

// Only packages involved in real, documented supply-chain attacks. Kept alongside the
// OpenSSF dataset so these are flagged even before the dataset has been synced.
export const KNOWN_MALICIOUS_PACKAGES: ReadonlySet<string> = new Set([
  'event-stream',    // 2018: injected flatmap-stream to steal Bitcoin
  'flatmap-stream',  // Payload delivered via event-stream
]);

const SUSPICIOUS_PREFIXES = ['@free-', '@hack-', '@crack-', '@keygen-'];

export class DependencyAnalyzer {
  analyze(
    packageJson: PackageJson,
    skillPath: string,
    config: VettingConfig,
    maliciousDb?: MaliciousPackagesIndex | null,
  ): Finding[] {
    const findings: Finding[] = [];
    const pkgFile = `${skillPath}/package.json`;

    // Specs npm can install for each name: optionalDependencies replaces the same name in
    // dependencies, and devDependencies is installed too when the skill is the install root.
    const specsByName = collectManifestSpecs(packageJson);

    if (maliciousDb) {
      // One finding per package: the exact match if any spec has one, else the first possible one.
      for (const [name, specs] of specsByName) {
        let best: { match: MaliciousMatch; target: string; evidence: string } | undefined;
        for (const spec of specs) {
          const target = resolveNpmAlias(name, spec);
          if (!target) continue;
          const match = matchDeclaredDependency(maliciousDb, target.name, target.spec);
          if (match && (!best || (best.match.certainty !== 'exact' && match.certainty === 'exact'))) {
            best = { match, target: target.name, evidence: `${name}@${spec}` };
          }
        }
        if (best) findings.push(maliciousFinding(best.match, best.target, best.evidence, pkgFile));
      }
    }

    // Merge user-configured blocked packages with known malicious ones
    const blockedPackages = new Set([
      ...KNOWN_MALICIOUS_PACKAGES,
      ...(config.blockedPackages ?? []),
    ]);

    for (const [name, specs] of specsByName) {
      const external = specs.find(
        (v) =>
          /^https?:/i.test(v) ||
          /^(?:git|git\+\w+|github|gitlab|bitbucket|gist):/i.test(v) ||
          v.includes('github:') ||
          // SCP-style Git SSH specs like git@github.com:owner/repo.git. Dist-tags such as
          // "git-next" carry no userinfo and no colon, so they stay unflagged.
          /^[\w.-]+@[\w.-]+:\S/.test(v),
      );
      const local = specs.find((v) => v.startsWith('file:'));

      // Known malicious or user-blocked packages
      if (blockedPackages.has(name)) {
        findings.push({
          id: generateFindingId(),
          severity: 'CRITICAL',
          category: 'DEPENDENCY_RISK',
          message: `Blocked dependency: ${name}`,
          file: pkgFile,
          evidence: `${name}@${specs[0]}`,
          cwe: 'CWE-829',
        });
      }

      // Suspicious prefixes
      for (const prefix of SUSPICIOUS_PREFIXES) {
        if (name.startsWith(prefix)) {
          findings.push({
            id: generateFindingId(),
            severity: 'WARNING',
            category: 'DEPENDENCY_RISK',
            message: `Suspicious package prefix: ${prefix}`,
            file: pkgFile,
            evidence: name,
          });
        }
      }

      // Unversioned deps (git/http/github:)
      if (external) {
        findings.push({
          id: generateFindingId(),
          severity: 'WARNING',
          category: 'DEPENDENCY_RISK',
          message: 'External/unversioned dependency — cannot verify integrity',
          file: pkgFile,
          evidence: `${name}@${truncateEvidence(external, 50)}`,
          cwe: 'CWE-829',
        });
      }

      // Local file: protocol
      if (local) {
        findings.push({
          id: generateFindingId(),
          severity: 'WARNING',
          category: 'DEPENDENCY_RISK',
          message: 'Local file dependency — verify path safety',
          file: pkgFile,
          evidence: `${name}@${local}`,
        });
      }
    }

    // Lifecycle scripts
    const dangerousScripts = ['postinstall', 'preinstall', 'install', 'prepare'];
    if (packageJson.scripts) {
      for (const script of dangerousScripts) {
        const scriptContent = packageJson.scripts[script];
        if (scriptContent) {
          findings.push({
            id: generateFindingId(),
            severity: script === 'postinstall' ? 'CRITICAL' : 'WARNING',
            category: 'DEPENDENCY_RISK',
            message: `Package contains ${script} script — executes automatically`,
            file: pkgFile,
            evidence: truncateEvidence(scriptContent),
            cwe: 'CWE-829',
          });
        }
      }
    }

    return findings;
  }

  /**
   * Check every package pinned in a package-lock.json / npm-shrinkwrap.json against the
   * OpenSSF malicious-packages index. Handles lockfile v1 (nested `dependencies`) and v2/v3 (`packages`).
   */
  analyzeLockfile(lockfile: PackageLock, file: string, maliciousDb: MaliciousPackagesIndex): Finding[] {
    const findings: Finding[] = [];
    for (const { name, version } of this.extractLockfilePackages(lockfile)) {
      const match = matchExactVersion(maliciousDb, name, version);
      if (match) findings.push(maliciousFinding(match, name, `${name}@${version}`, file));
    }
    return findings;
  }

  /** Registry-installed name/version pairs pinned in a lockfile (v1, v2 and v3), deduplicated. */
  extractLockfilePackages(lockfile: PackageLock, siblingManifest?: PackageJson | null): OsvQuery[] {
    const out: OsvQuery[] = [];
    const direct = directUrlKeys(lockfile, siblingManifest);
    const seen = new Set<string>();

    const check = (name: string, version: unknown): void => {
      if (typeof version !== 'string' || name === '') return;
      const key = `${name}@${version}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push({ name, version });
    };

    if (lockfile.packages && typeof lockfile.packages === 'object') {
      for (const [key, entry] of Object.entries(lockfile.packages)) {
        if (!entry || typeof entry !== 'object' || key === '') continue;
        const idx = key.lastIndexOf('node_modules/');
        if (idx === -1 || entry.link === true || !fromRegistry(entry.resolved) || isDeclaredDirect(direct.get(key), entry.resolved)) continue;
        check(entry.name ?? key.slice(idx + 'node_modules/'.length), entry.version);
      }
    }

    const walk = (deps: Record<string, LockfileEntry> | null | undefined, depth: number): void => {
      if (!deps || typeof deps !== 'object' || depth > 64) return;
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry || typeof entry !== 'object') continue;
        const version = entry.version;
        const declaredDirect = depth === 0 && isDeclaredDirect(direct.get(`v1:${name}`), entry.resolved);
        if (!fromRegistry(entry.resolved) || declaredDirect || (typeof version === 'string' && isDirectSpec(name, version))) {
          walk(entry.dependencies, depth + 1);
          continue;
        }
        // v1 aliases record the real package as "npm:<name>@<version>".
        const alias = typeof version === 'string' ? resolveNpmAlias(name, version) : null;
        check(alias?.name ?? name, alias?.spec ?? version);
        walk(entry.dependencies, depth + 1);
      }
    };
    walk(lockfile.dependencies, 0);

    return out;
  }

  /** Name/version pairs from package.json whose spec is an exact version (ranges cannot be looked up). */
  extractManifestPackages(packageJson: PackageJson): OsvQuery[] {
    const out: OsvQuery[] = [];
    const seen = new Set<string>();
    for (const [name, specs] of collectManifestSpecs(packageJson)) {
      for (const spec of specs) {
        const target = resolveNpmAlias(name, spec);
        const version = target ? semver.valid(target.spec.replace(/^=/, '')) : null;
        if (!target || !version) continue;
        const key = `${target.name}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ name: target.name, version });
      }
    }    return out;
  }

  /**
   * Turn an OSV check result into findings. MAL-* advisories are CRITICAL. Other advisories
   * (CVE/GHSA) are not malware and are reported as INFO only. When the check fell back to the
   * built-in list, packages on that list are flagged CRITICAL.
   */
  osvFindings(result: OsvCheckResult, file: string): Finding[] {
    const findings: Finding[] = [];
    for (const hit of result.hits) {
      const evidence = `${hit.name}@${hit.version}`;
      if (hit.malIds.length > 0) {
        const ids = hit.malIds.slice(0, 3).join(', ') + (hit.malIds.length > 3 ? ', ...' : '');
        findings.push({
          id: generateFindingId(),
          severity: 'CRITICAL',
          category: 'DEPENDENCY_RISK',
          message: `Known malicious package (OSV ${ids}): ${hit.name}`,
          file,
          evidence: truncateEvidence(evidence, 100),
          cwe: 'CWE-506',
        });
      }
      if (hit.otherIds.length > 0) {
        findings.push({
          id: generateFindingId(),
          severity: 'INFO',
          category: 'DEPENDENCY_RISK',
          message: `Package has ${hit.otherIds.length} non-malware OSV advisories: ${hit.name}`,
          file,
          evidence: truncateEvidence(`${evidence} (${hit.otherIds.slice(0, 3).join(', ')})`, 100),
        });
      }
    }
    for (const q of result.fallbackHits) {
      findings.push({
        id: generateFindingId(),
        severity: 'CRITICAL',
        category: 'DEPENDENCY_RISK',
        message: `Blocked dependency: ${q.name}`,
        file,
        evidence: `${q.name}@${q.version}`,
        cwe: 'CWE-829',
      });
    }
    return findings;
  }
}

/**
 * Specs npm can install for each name: optionalDependencies replaces the same name in
 * dependencies (whatever its spec form), and devDependencies is installed too when the
 * skill is the install root.
 */
function collectManifestSpecs(packageJson: PackageJson): Map<string, string[]> {
  const specsByName = new Map<string, string[]>();
  const addSpec = (name: string, spec: unknown) => {
    if (typeof spec !== 'string') return;
    const specs = specsByName.get(name) ?? [];
    if (!specs.includes(spec)) specs.push(spec);
    specsByName.set(name, specs);
  };
  const prod = packageJson.dependencies ?? {};
  const optional = packageJson.optionalDependencies ?? {};
  for (const name of new Set([...Object.keys(prod), ...Object.keys(optional)])) {
    addSpec(name, Object.hasOwn(optional, name) ? optional[name] : prod[name]);
  }
  for (const [name, spec] of Object.entries(packageJson.devDependencies ?? {})) addSpec(name, spec);
  return specsByName;
}

/** True when a declared spec installs from a URL, git, or local path instead of a registry. */
function isDirectSpec(_name: string, spec: string): boolean {
  if (spec.startsWith('npm:')) return false;
  return (
    // npm also accepts single-slash URL forms (https:/host/path), which it normalizes.
    /^https?:\/\//i.test(spec) ||
    /^https?:\/[^/]/i.test(spec) ||
    /^(?:file|link|git|git\+\w+|github|gitlab|bitbucket|gist|workspace):/i.test(spec) ||
    // SCP-style Git SSH specs like git@github.com:owner/repo.git.
    /^[\w.-]+@[\w.-]+:\S/.test(spec) ||
    /^(?:\.{1,2}(?:\/|$)|~\/|\/)/.test(spec) ||
    // Nested relative local paths npm resolves from the manifest directory. The owner/repo
    // shorthand below only matches a single slash, so deeper paths are local tarballs/folders.
    /^(?:[\w.-]+\/){2,}[\w.~-]+$/.test(spec) ||
    /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)
  );
}

/** A declared URL spec only excludes the lockfile entry when that URL is what was resolved (overrides can replace it). */
function isDeclaredDirect(spec: string | undefined, resolved: unknown): boolean {
  if (spec === undefined) return false;
  // npm overrides can replace a declared non-URL spec (file:, git, local tarball) with a
  // registry version; the lockfile then pins registry bits that still need advisory checks.
  if (
    typeof resolved === 'string' &&
    /^https?:\/\//i.test(resolved) &&
    !/^https?:\//i.test(spec) &&
    isRegistryResolved(resolved)
  ) return false;
  if (!/^https?:\//i.test(spec) || typeof resolved !== 'string') return true;
  // npm normalizes single-slash URL specs (https:/host/path) to the standard form before resolving.
  const strip = (u: string) => u.replace(/^(https?):\/(?!\/)/i, '$1://').replace(/#.*$/, '');
  return strip(resolved) === strip(spec);
}

/**
 * Registry tarball URLs npm writes into lockfiles, excluding arbitrary HTTPS tarball sources. */
function isRegistryResolved(resolved: string): boolean {
  try {
    const host = new URL(resolved).hostname.toLowerCase();
    return host === 'registry.npmjs.org' || host.endsWith('.npmjs.org') || host === 'registry.yarnpkg.com';
  } catch {
    return false;
  }
}

/**
 * Lockfile keys (v2/v3 `node_modules/...` paths, and `v1:<name>` for top-level v1 entries) whose
 * declaring spec, in the lockfile or the sibling package.json, is a direct URL/git/file spec.
 */
function directUrlKeys(lockfile: PackageLock, sibling?: PackageJson | null): Map<string, string> {
  const direct = new Map<string, string>();
  if (!lockfile || typeof lockfile !== 'object') return direct;
  // Effective spec per name. Later groups override earlier ones, as npm does:
  // dependencies < optionalDependencies < devDependencies (root only).
  const effective = (...groups: unknown[]): Map<string, string> => {
    const out = new Map<string, string>();
    for (const g of groups) {
      if (!g || typeof g !== 'object') continue;
      for (const [n, s] of Object.entries(g)) if (typeof s === 'string') out.set(n, s);
    }
    return out;
  };
  if (sibling && typeof sibling === 'object') {
    for (const [name, spec] of effective(sibling.dependencies, sibling.optionalDependencies, sibling.devDependencies)) {
      if (!isDirectSpec(name, spec)) continue;
      direct.set(`node_modules/${name}`, spec);
      direct.set(`v1:${name}`, spec);
    }
  }
  const packages = lockfile.packages && typeof lockfile.packages === 'object' ? lockfile.packages : {};
  for (const [key, entry] of Object.entries(packages)) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    const specs = effective(e.dependencies, e.optionalDependencies, key === '' ? e.devDependencies : undefined);
    for (const [name, spec] of specs) {
      if (!isDirectSpec(name, spec)) continue;
      // Resolve like node: nearest node_modules/<name> from the declaring package upward.
      let base = key;
      for (;;) {
        const candidate = base === '' ? `node_modules/${name}` : `${base}/node_modules/${name}`;
        if (Object.hasOwn(packages, candidate)) {
          direct.set(candidate, spec);
          break;
        }
        if (base === '') break;
        const i = base.lastIndexOf('/node_modules/');
        base = i === -1 ? '' : base.slice(0, i);
      }
      if (key === '') direct.set(`v1:${name}`, spec);
    }
  }
  return direct;
}

/** False for lockfile entries installed from git, a local path or a local tarball rather than a registry. */
function fromRegistry(resolved: string | undefined): boolean {
  if (typeof resolved !== 'string') return true;
  return !/^(file:|link:|git[+:]|github:|gitlab:|bitbucket:|\.{1,2}\/|[a-zA-Z]:\\)/.test(resolved);
}

/** Resolve `"alias": "npm:real-name@^1.0.0"` to the package that actually gets installed. */
function resolveNpmAlias(name: string, spec: string): { name: string; spec: string } | null {
  if (!spec.startsWith('npm:')) {
    // git, URL and file: specs are not installed from the registry.
    return isDirectSpec(name, spec) ? null : { name, spec };
  }
  const target = spec.slice(4);
  const at = target.lastIndexOf('@');
  if (at <= 0) return { name: target, spec: '*' };
  return { name: target.slice(0, at), spec: target.slice(at + 1) };
}

function maliciousFinding(match: MaliciousMatch, name: string, evidence: string, file: string): Finding {
  const ids = match.ids.slice(0, 3).join(', ') + (match.ids.length > 3 ? ', ...' : '');
  return {
    id: generateFindingId(),
    severity: match.certainty === 'exact' ? 'CRITICAL' : 'WARNING',
    category: 'DEPENDENCY_RISK',
    message:
      match.certainty === 'exact'
        ? `Known malicious package (OpenSSF ${ids}): ${name}`
        : `Dependency range can resolve to a known malicious version (OpenSSF ${ids}): ${name}`,
    file,
    evidence: truncateEvidence(evidence, 100),
    cwe: 'CWE-506',
  };
}
