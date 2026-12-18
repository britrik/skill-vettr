import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Finding, FindingCategory, SemgrepScanInfo, ToolsInterface } from '../types.js';
import { SEMGREP_RULES } from './semgrep-rules.js';

const MAX_FILES = 200;
const MAX_FILE_BYTES = 1_000_000;
const MAX_BYTES = 2_000_000;
const EXTENSIONS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.py', '.sh', '.bash',
]);
const RULE_CATEGORIES = new Map<string, FindingCategory>([
  ['vettr-js-execution', 'SHELL_INJECTION'],
  ['vettr-js-network', 'NETWORK_RISK'],
  ['vettr-js-state', 'PERMISSION_RISK'],
  ['vettr-python-input', 'PERMISSION_RISK'],
  ['vettr-shell-input', 'SHELL_INJECTION'],
]);

type Scan = { info: SemgrepScanInfo; findings: Finding[] };
type Run = (cwd: string, args: string[]) => Promise<string>;

const activeGroups = new Set<() => void>();
const stopGroups = () => { for (const stop of activeGroups) stop(); };
function onHostSignal(signal: NodeJS.Signals): void {
  stopGroups();
  if (process.listenerCount(signal) === 1) {
    process.removeListener(signal, onHostSignal);
    process.kill(process.pid, signal);
  }
}

function trackGroup(stop: () => void): () => void {
  if (!activeGroups.size) {
    process.prependListener('SIGINT', onHostSignal);
    process.prependListener('SIGTERM', onHostSignal);
    process.prependListener('exit', stopGroups);
  }
  activeGroups.add(stop);
  return () => {
    activeGroups.delete(stop);
    if (!activeGroups.size) {
      process.removeListener('SIGINT', onHostSignal);
      process.removeListener('SIGTERM', onHostSignal);
      process.removeListener('exit', stopGroups);
    }
  };
}

export function runSemgrep(cwd: string, args: string[], timeoutMs = 30_000): Promise<string> {
  const processGroup = process.platform !== 'win32';
  const child = spawn('semgrep', args, {
    cwd,
    detached: processGroup,
    stdio: ['ignore', 'pipe', 'ignore'],
    env: {
      PATH: process.env.PATH,
      ...(process.env.SystemRoot && { SystemRoot: process.env.SystemRoot }),
      HOME: cwd,
      USERPROFILE: cwd,
      SEMGREP_SETTINGS_FILE: path.join(cwd, 'settings.yml'),
      SEMGREP_ENABLE_VERSION_CHECK: '0',
    },
  });
  return new Promise((resolve, reject) => {
    const output: Buffer[] = [];
    let bytes = 0;
    let exceeded = false;
    let stopped = false;
    const stop = () => {
      if (stopped) return;
      stopped = true;
      try {
        if (processGroup && child.pid) process.kill(-child.pid, 'SIGKILL');
        else child.kill('SIGKILL');
      } catch {
        // The child may have already exited.
      }
      child.stdout.destroy();
    };
    const hitLimit = () => {
      exceeded = true;
      stop();
    };
    const untrack = processGroup ? trackGroup(stop) : undefined;
    const cleanup = () => {
      clearTimeout(timer);
      untrack?.();
    };
    const timer = setTimeout(hitLimit, timeoutMs);
    child.stdout.on('data', (chunk: Buffer) => {
      if (exceeded) return;
      bytes += chunk.length;
      if (bytes > 2_000_000) hitLimit();
      else output.push(chunk);
    });
    child.once('error', (error) => {
      cleanup();
      reject(error);
    });
    child.once('close', (code) => {
      cleanup();
      if (exceeded) reject(Object.assign(new Error('Semgrep scan limit exceeded'), { killed: true }));
      else if (code !== 0) reject(new Error('Semgrep scan failed'));
      else resolve(Buffer.concat(output).toString('utf8'));
    });
  });
}

function failure(status: 'error' | 'unavailable', reason: string): Scan {
  return { info: { status, reason }, findings: [] };
}

function parseOutput(stdout: string, cwd: string, targets: Map<string, string>, skipped: number): Scan {
  const output = JSON.parse(stdout);
  if (!output || !Array.isArray(output.results) || !Array.isArray(output.errors) ||
      !Array.isArray(output.paths?.scanned)) {
    throw new Error('Invalid scan report');
  }
  const scanned = new Set<string>();
  for (const file of output.paths.scanned) {
    if (typeof file !== 'string' || !targets.has(path.resolve(cwd, file))) {
      throw new Error('Invalid scanned path');
    }
    scanned.add(path.resolve(cwd, file));
  }
  const findings: Finding[] = [];
  for (const result of output.results) {
    const category = RULE_CATEGORIES.get(result?.check_id);
    const staged = typeof result?.path === 'string' ? path.resolve(cwd, result.path) : undefined;
    const file = staged && scanned.has(staged) && targets.get(staged);
    const line = result?.start?.line;
    if (!category || !file || !Number.isSafeInteger(line) || line < 1 ||
        typeof result.extra?.message !== 'string') {
      throw new Error('Invalid finding');
    }
    findings.push({
      id: crypto.randomBytes(8).toString('hex'),
      category,
      severity: 'WARNING',
      message: `Semgrep (advisory): ${result.extra.message}`,
      file,
      line,
      evidence: result.check_id,
      source: 'semgrep',
    });
  }
  const missing = skipped + targets.size - scanned.size;
  const diagnostics: string[] = [];
  if (missing) diagnostics.push(`${missing} eligible file(s) not scanned`);
  if (output.errors.length) diagnostics.push(`${output.errors.length} Semgrep diagnostic(s)`);
  return {
    info: {
      status: diagnostics.length ? 'partial' : 'completed',
      scannedFiles: scanned.size,
      ...(diagnostics.length ? { reason: diagnostics.join('; ') } : {}),
    },
    findings,
  };
}

export class SemgrepAnalyzer {
  constructor(private readonly run: Run = runSemgrep) {}

  async analyze(files: string[], tools: Pick<ToolsInterface, 'readFile'>): Promise<Scan> {
    const eligible = files.filter((file) => EXTENSIONS.has(path.extname(file).toLowerCase()));
    if (!eligible.length) return { info: { status: 'no-targets' }, findings: [] };
    let cwd: string | undefined;
    try {
      cwd = await fs.mkdtemp(path.join(os.tmpdir(), 'vettr-semgrep-'));
      await fs.mkdir(path.join(cwd, 'targets'));
      await fs.writeFile(path.join(cwd, 'rules.yml'), SEMGREP_RULES);
      const targets = new Map<string, string>();
      let bytes = 0;
      for (const file of eligible.slice(0, MAX_FILES)) {
        const content = await tools.readFile(file).catch(() => undefined);
        if (content === undefined) continue;
        const size = Buffer.byteLength(content);
        if (size > MAX_FILE_BYTES || bytes + size > MAX_BYTES) continue;
        const ext = path.extname(file).toLowerCase();
        const stagedExt = ext === '.mts' || ext === '.cts' ? '.ts' : ext;
        const target = path.join(cwd, 'targets', `${targets.size}${stagedExt}`);
        await fs.writeFile(target, content);
        targets.set(target, file);
        bytes += size;
      }
      if (!targets.size) {
        return { info: { status: 'partial', scannedFiles: 0, reason: 'No eligible files could be staged' }, findings: [] };
      }
      let stdout: string;
      try {
        stdout = await this.run(cwd, [
          'scan', '--oss-only', '--config', 'rules.yml', '--json', '--quiet',
          '--metrics=off', '--disable-nosem', '--no-git-ignore', '--no-rewrite-rule-ids',
          '--max-target-bytes=1000000', 'targets',
        ]);
      } catch (err) {
        const { code, killed } = err as NodeJS.ErrnoException & { killed?: boolean };
        if (code === 'ENOENT') return failure('unavailable', 'Semgrep executable not found on PATH');
        if (killed) return failure('error', 'Semgrep exceeded its time or output limit');
        return failure('error', 'Semgrep scan failed');
      }
      try {
        return parseOutput(stdout, cwd, targets, eligible.length - targets.size);
      } catch {
        return failure('error', 'Semgrep returned an invalid JSON report');
      }
    } catch {
      return failure('error', 'Could not prepare Semgrep scan');
    } finally {
      if (cwd) await fs.rm(cwd, { recursive: true, force: true }).catch(() => {});
    }
  }
}
