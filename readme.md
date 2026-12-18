# skill-vettr v2.1.0

Static analysis security scanner for OpenClaw skills. Analyses code before installation to detect common threats.

## Quick Start

```bash
cd ~/.openclaw/skills/skill-scanner
npm install
npm run build
npm test
```

> ⚠️ `npm install` runs dependency lifecycle scripts (tree-sitter includes native builds). For stronger isolation, install inside a container or use `npm ci --ignore-scripts` (note: AST analysis may break without tree-sitter WASM artifacts).

## What It Does

skill-vettr scans a skill's source code, dependencies, and metadata for security issues. It uses:

- **tree-sitter AST parsing** for structural code analysis (eval, exec, spawn, dynamic require, prototype pollution, etc.)
- **Type-aware rules** ([ts-morph](https://github.com/dsherret/ts-morph), one in-memory project per scan): untrusted input reaching child processes, filesystem writes or network requests, and imports that don't resolve or aren't declared in `package.json`
- **Regex patterns** for things AST can't detect (prompt injection, homoglyph attacks, encoded function names)
- **Dependency analysis** for known malicious packages (the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) dataset), vulnerabilities (optional CVE Lite), suspicious prefixes, and lifecycle scripts
- **Metadata analysis** for typosquatting (Levenshtein distance), dangerous permissions, blocked authors

## What It Doesn't Do

This is a heuristic scanner. It has inherent limitations:

- Cannot detect runtime-only behaviour (e.g., code that downloads malware at runtime from an innocuous-looking URL)
- AST queries can be evaded by sufficiently motivated attackers (e.g., multi-stage string construction)
- Only scans JS/TS code files — binary payloads, images, and other non-text files are skipped
- Does not sandbox or execute the target skill
- The local OpenSSF dataset only covers packages someone has reported, and is only as fresh as your last `/skill:vet-sync`. Before the first sync, malware advisories are checked only when the independent OSV.dev lookup is enabled and available.
- Malicious-package matching covers npm `MAL-` advisories, not ordinary vulnerabilities (CVE/GHSA)

For high-security environments, combine with sandboxing and manual review.

## External Binaries

The `vet-url` and `vet-clawhub` commands invoke external binaries via `execSafe` (uses `execFile`, no shell spawned):

| Binary | Command | Purpose |
|--------|---------|---------|
| `git` | `vet-url` | Clone `.git` URLs (hooks disabled via `-c core.hooksPath=/dev/null`; connection pinned to the validated public address; user and system git config ignored) |
| `tar` | `vet-url` | Extract archives (`--no-same-owner --no-same-permissions`) |
| `clawhub` | `vet-clawhub` | Fetch skills from ClawHub registry |

The `/skill:vet` command (local path) requires only `node`. Ensure external binaries are trusted and available on `PATH` before using remote vetting commands.

## Usage

**Vet a local skill directory:**
```
/skill:vet --path ~/Downloads/suspicious-skill
```

**Vet from URL:**
```
/skill:vet-url --url https://github.com/org/skill/archive/main.tar.gz
```

**Vet from ClawHub:**
```
/skill:vet-clawhub --skill some-skill-name
```

**Refresh the malicious-packages dataset:**
```
/skill:vet-sync
```

## Malicious-package dataset

`/skill:vet-sync` downloads the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) repository as one tarball from `codeload.github.com` (about 50 MB), keeps only the npm `MAL-` advisories (withdrawn ones are dropped), and writes a compact index (about 15 MB) to `~/.openclaw/skill-vettr/malicious-packages-npm.json`. Scans then read that file and need no network.

Each scan checks `dependencies`, `devDependencies` and `optionalDependencies` in every `package.json` (resolving `npm:` aliases), and every package pinned in `package-lock.json` or `npm-shrinkwrap.json`:

- **CRITICAL**: the package is malicious in every version, or the declared or locked version is listed as malicious.
- **WARNING**: a declared range (or a dist-tag such as `latest`) can resolve to a listed malicious version.

Every report records which dataset it used (`metadata.maliciousPackagesDb`: the upstream commit, sync time, advisory count, and whether it is older than `maliciousPackagesMaxAgeHours`), so a result can be reproduced against the same dataset. Vettr no longer blocks package names from a built-in list. Sync the OpenSSF index for offline malware detection, or add names to `blockedPackages` to block them regardless of version.

## Offline dependency vulnerability scanning

Install the [OWASP CVE Lite CLI](https://github.com/OWASP/cve-lite-cli) separately and put its `cve-lite` executable on OpenClaw's trusted `PATH`. Vettr was tested with `npm install -g cve-lite-cli@1.49.0` (the CLI requires Node 22.13+ in the 22.x line or Node 23.4+). Sync an advisory snapshot to a trusted location outside any scanned skill:

```bash
cve-lite advisories sync --output /absolute/path/to/advisories.db
```

On Windows, Vettr uses OpenClaw's Node runtime to launch the globally installed npm package from the directory on `PATH` that contains its shim; that runtime must also meet the CLI's Node requirement.

Set `"cveLiteDbPath": "/absolute/path/to/advisories.db"` in the `skill-vettr` config. Refresh the snapshot periodically with the same command; Vettr never downloads or updates it during a scan. The report records coverage, the CLI version and the advisory database SHA-256. An unavailable, failed or partial scan does not mean the skill has no vulnerabilities.

The scanner uses npm lockfiles, `pnpm-lock.yaml`, `yarn.lock` and text `bun.lock`, or falls back to exact dependency versions in `package.json` when no lockfile is present. Manifest ranges are not resolved online and are reported as incomplete coverage. Findings identify direct or transitive packages and include remediation guidance; Vettr does not run fixes or install dependencies. Critical vulnerabilities block installation, high/medium/unknown are warnings, and low are informational. Warnings and informational findings contribute to the usual risk score.

OpenSSF `MAL-*` findings stay separate. To keep both checks offline, sync the OpenSSF index separately with `/skill:vet-sync`, leave `maliciousPackagesAutoSync` off, and set `osvOffline` to true.

## Configuration

Add to `~/.openclaw/config.json`:

```json
{
  "skill-vettr": {
    "maxRiskScore": 50,
    "requireAuthor": true,
    "autoVet": true,
    "maxNetworkCalls": 5,
    "allowedHosts": ["api.openai.com", "api.anthropic.com", "registry.npmjs.org"],
    "blockedAuthors": [],
    "blockedPackages": [],
    "typosquatTargets": ["my-important-skill"],
    "maliciousPackagesAutoSync": false
  }
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `maxRiskScore` | 50 | Score at or above which installation is blocked |
| `requireAuthor` | true | Warn if SKILL.md lacks an author field |
| `autoVet` | false | Automatically vet skills on `skill:pre-install` hook |
| `maxNetworkCalls` | 5 | Excess network calls beyond this add to risk score |
| `allowedHosts` | (see above) | Hostnames that are allowed for network calls |
| `blockedAuthors` | [] | Author names to block outright |
| `blockedPackages` | [] | npm package names to block regardless of version |
| `typosquatTargets` | [] | Skill names to check for typosquatting similarity |
| `maliciousPackagesDbPath` | `~/.openclaw/skill-vettr/malicious-packages-npm.json` | Where `/skill:vet-sync` writes the OpenSSF index; `""` turns the check off |
| `osvOffline` | `false` | Skip OSV.dev batch lookups; `SKILL_VETTR_OFFLINE=1` does the same. Online `MAL-*` hits are CRITICAL. Basic non-malware OSV notices are used only when CVE Lite is not configured. |
| `cveLiteDbPath` | unset | Absolute path to the synced CVE Lite advisory database; enables the offline vulnerability scan |
| `maliciousPackagesAutoSync` | false | Sync before vetting when the index is missing or older than `maliciousPackagesRefreshHours` |
| `maliciousPackagesRefreshHours` | `maliciousPatternsRefreshHours` (24) | Index age that triggers an automatic sync |
| `maliciousPackagesMaxAgeHours` | 168 | Index age at which reports mark the dataset stale |
| `typeAwareMaxFiles` | 200 | Skip the type-aware rules (one INFO finding) above this many code files |
| `typeAwareMaxBytes` | 2000000 | Skip the type-aware rules (one INFO finding) above this many bytes of code |
| `semgrepEnabled` | `false` | Run the optional, advisory-only Semgrep OSS scan |

## Type-aware rules

After the per-file scan, skill-vettr loads every code file into one in-memory ts-morph project (no disk access, no lib files, nothing executed or emitted) and resolves names with the TypeScript checker, so aliases (`import { exec as run }`), namespace and default imports, `require()` destructuring and shadowed names are handled.

| Rule | Severity | Category | CWE |
|------|----------|----------|-----|
| Untrusted input reaches `child_process` (`exec`, `execSync`, `spawn`, `spawnSync`, `execFile`, `execFileSync`, `fork`) | CRITICAL | SHELL_INJECTION | CWE-78 |
| Untrusted input reaches an `fs` write path (`writeFile`, `appendFile`, `createWriteStream`, `rm`, `unlink` and their sync forms) | WARNING | PATH_TRAVERSAL | CWE-22 |
| Untrusted input reaches `fetch` or `http`/`https` `request`/`get` | WARNING | NETWORK_RISK | CWE-918 |
| Relative import that doesn't resolve to a file in the skill | WARNING | DEPENDENCY_RISK | CWE-829 |
| Bare import of a package missing from the nearest `package.json` (`dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`; built-ins and `@openclaw/sdk` are exempt) | WARNING | DEPENDENCY_RISK | CWE-829 |

Untrusted input is the parameters of handlers passed to `*.commands.register(name, handler)` and `*.hooks.on(name, handler)`, and `process.argv`. Taint follows assignments, destructuring, property access, template literals, concatenation, `String()`, `JSON.stringify()`, `path.join()`/`path.resolve()`, common string methods, and arguments passed to functions declared in the skill. The evidence shows the flow, e.g. `args -> args.path -> cmd -> exec(...)`.

Limits: taint does not follow values through object fields, return values, class members or across module boundaries, so it under-reports rather than over-reports.

## Optional Semgrep OSS scan

Install the external CLI (tested with `pipx install semgrep==1.186.0`), put `semgrep` on the OpenClaw process's trusted `PATH`, and set `"semgrepEnabled": true` in the `skill-vettr` config. The regular vetting commands then run five bundled taint rules locally with metrics and version checks disabled. Vettr does not install Semgrep, download rule packs, or execute the skill's code.

The rules look for selected runtime inputs (such as arguments, environment variables, and code reading `SKILL.md`) flowing into shell execution, dynamic evaluation, filesystem or environment access, and network calls. They scan JS/TS, Python and Bash scripts with supported file extensions. They do not analyze `SKILL.md` prose as code or trace flows between files, languages, or processes.

Semgrep findings are marked advisory and do not affect the risk score, recommendation, or installation hook. The report indicates if Semgrep is missing, fails, or only scans part of the source. The pass stages up to 200 eligible files, at most 1 MB per file and 2 MB total, and limits the scanner to 30 seconds. Skill-provided Semgrep/Git ignore files and inline suppressions are not honored; Vettr's normal file selection (including trusted `.vettrignore` exclusions) still applies.

## Risk Levels

| Level | Score | Recommendation |
|-------|-------|----------------|
| SAFE | 0 | INSTALL |
| LOW | 1-19 | INSTALL |
| MEDIUM | 20-39 | REVIEW |
| HIGH | 40-69 | REVIEW or BLOCK |
| CRITICAL | 70+ | BLOCK |

## Testing

```bash
npm run build
npm test
```

Tests use Node's built-in test runner (`node:test`). The test suite covers each analyzer independently plus end-to-end integration tests against fixture skill directories.

## Security Notes

The `vet` and `vet-url` commands allow paths under the current working directory (`process.cwd()`) as a convenience, so you can vet skills directly in your workspace without copying them elsewhere. The trade-off is that any path under `cwd` is accepted for vetting, which may be a broader scope than intended if you run the tool from a high-privilege or sensitive directory. In high-security environments, consider running skill-vettr from a dedicated, isolated directory to limit the allowed root scope.

The `vet-url` command downloads and extracts remote archives into a temporary directory. This is necessary for its purpose but means external binaries (`tar`, `git`) touch the filesystem. Archives are downloaded in-process (max 50 MB, 120s timeout) only from hosts that resolve to public addresses, with each redirect re-validated, and decompressed in-process with a 200 MB cap before `tar` sees them. After extraction or cloning, the skill is refused if its files add up to more than 200 MB, which also catches tar sparse members that declare more than they store. `.git` clones resolve the host first, reject it unless every address is public, and pin git's connection to those addresses (`http.curloptResolve`, IPv4 preferred), so DNS rebinding cannot point the clone at an internal host; redirects are disabled and user/system git config (URL rewrites, proxies, credential helpers) is ignored. Address pinning needs git 2.37 or later (older git silently ignores `http.curloptResolve`), so `vet-url` refuses `.git` URLs when git is older or its version can't be read. The `vet-clawhub` command similarly invokes the `clawhub` CLI. Run these commands only against URLs and slugs you have reason to trust, and prefer running inside a disposable container or VM for untrusted sources.

If you enable the `autoVet` hook, review your configuration carefully — it will automatically invoke the vetting engine on every `skill:pre-install` event.

## Publishing

The root directory of this repository is the publishable artifact. There is no separate build or packaging step required — publish directly from the repo root.

## Licence

MIT

## Download History

[![Download History](https://skill-history.com/chart/britrik/skill-vettr.svg)](https://skill-history.com/britrik/skill-vettr)
