import { execFile as execFileCallback } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFileCallback);

export interface ExecResult {
  stdout: string;
  stderr: string;
}

const ALLOWED_COMMANDS = new Set([
  'git',
  'tar',
  'clawhub',
  'cve-lite',
]);

const COMMAND_TIMEOUTS: Record<string, number> = {
  git: 60_000,
  tar: 10_000,
  clawhub: 60_000,
};

export async function execSafe(
  command: string,
  args: string[],
  opts: {
    cwd?: string; timeout?: number; env?: Record<string, string>;
    acceptedExitCodes?: number[]; cveLiteEntrypoint?: string;
  } = {},
): Promise<ExecResult> {
  if (!ALLOWED_COMMANDS.has(command)) {
    throw new Error(`Command "${command}" is not permitted`);
  }

  const entrypoint = opts.cveLiteEntrypoint;
  if (entrypoint !== undefined && (command !== 'cve-lite' || !path.isAbsolute(entrypoint)
      || path.basename(entrypoint) !== 'index.js' || entrypoint.includes('\0'))) {
    throw new Error('Invalid CVE Lite entrypoint');
  }

  for (const arg of args) {
    // Block shell metacharacters in all arguments (even flags)
    // Note: execFile doesn't invoke a shell, so these wouldn't be interpreted,
    // but we block them anyway as defense-in-depth and to catch malformed input
    if (/[;&|`$(){}[\]<>]/.test(arg)) {
      throw new Error(`Argument contains shell metacharacters: "${arg.substring(0, 20)}"`);
    }
    // Block null bytes which could cause truncation issues
    if (arg.includes('\0')) {
      throw new Error('Argument contains null byte');
    }
  }

  const timeout = opts.timeout ?? COMMAND_TIMEOUTS[command] ?? 30_000;

  try {
    const result = await execFileAsync(entrypoint ? process.execPath : command, entrypoint ? [entrypoint, ...args] : args, {
      cwd: opts.cwd,
      timeout,
      maxBuffer: 10 * 1024 * 1024,
      env: {
        PATH: process.platform === 'win32'
          ? process.env['PATH'] ?? ''
          : '/usr/local/bin:/usr/bin:/bin',
        HOME: process.env['HOME'] ?? process.env['USERPROFILE'] ?? '',
        ...(process.env['LANG'] ? { LANG: process.env['LANG'] } : {}),
        ...opts.env,
      },
    });

    return {
      stdout: result.stdout?.toString() ?? '',
      stderr: result.stderr?.toString() ?? '',
    };
  } catch (err) {
    const failure = err as Error & { code?: string | number; stdout?: string; stderr?: string };
    if (typeof failure.code === 'number' && opts.acceptedExitCodes?.includes(failure.code)) {
      return { stdout: failure.stdout ?? '', stderr: failure.stderr ?? '' };
    }
    const message = err instanceof Error ? err.message : 'Unknown error';
    throw new Error(`Command "${command}" failed: ${message}`, { cause: err });
  }
}
