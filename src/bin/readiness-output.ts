import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { isMainThread } from 'node:worker_threads';
import { sameFile, writeSafeOutput, type OutputTarget } from './commands/safe-output';

export class ReadinessOutputError extends Error {
  constructor(readonly code: 'READINESS_OUTPUT_PROTECTED' | 'READINESS_OUTPUT_WRITE_FAILED') {
    super(code);
  }
}

type ReadinessOutput = {
  input: string;
  source?: { device: number; inode: number };
  target: OutputTarget;
};

function inputStat(input: string): fs.Stats | undefined {
  try { return fs.statSync(input); } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return undefined;
  }
}

// Capture before evaluation so a moved input cannot become an unprotected output.
export function prepareReadinessOutput(input: string, output: string, cwd = process.cwd()): ReadinessOutput {
  try {
    // Preserve the exact path components until the OS resolves the parent.
    // Collapsing link/.. or a trailing slash can select an unrelated file.
    if (!path.isAbsolute(cwd)) cwd = `${process.cwd()}${path.sep}${cwd}`;
    if (!path.isAbsolute(input)) input = `${cwd}${path.sep}${input}`;
    const leaf = path.basename(output);
    if (!leaf || leaf === '.' || leaf === '..' || output.endsWith(path.sep)) {
      throw new ReadinessOutputError('READINESS_OUTPUT_PROTECTED');
    }
    const requested = path.isAbsolute(output) ? output : `${cwd}${path.sep}${output}`;
    if (input === requested) throw new ReadinessOutputError('READINESS_OUTPUT_PROTECTED');
    const sourceStat = inputStat(input);
    const source = sourceStat ? { device: sourceStat.dev, inode: sourceStat.ino } : undefined;
    // The policy loader normalizes paths. Refuse ambiguous inputs when the
    // filesystem and the loader could select different files through link/..
    const normalized = path.resolve(input);
    if (normalized !== input) {
      const loaded = inputStat(normalized);
      if (source ? !loaded || !sameFile(loaded, source) : loaded !== undefined) {
        throw new ReadinessOutputError('READINESS_OUTPUT_PROTECTED');
      }
    }
    const parent = fs.realpathSync.native(path.dirname(requested));
    const resolved = path.join(parent, leaf);
    if (!source) {
      // Preserve failure reports for absent policies without creating the input via a parent alias.
      let inputParent: string | undefined;
      try { inputParent = fs.realpathSync.native(path.dirname(input)); } catch (error: unknown) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      if (inputParent && path.join(inputParent, path.basename(input)) === resolved) {
        throw new ReadinessOutputError('READINESS_OUTPUT_PROTECTED');
      }
      // An unresolved leaf symlink cannot establish a safe absent-input destination.
      try {
        if (fs.lstatSync(input).isSymbolicLink()) throw new Error('unresolved input alias');
      } catch (error: unknown) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
    }
    let existing: fs.Stats | undefined;
    try { existing = fs.lstatSync(resolved); } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (existing && (!existing.isFile() || existing.nlink > 1 || (source && sameFile(existing, source)))) {
      throw new ReadinessOutputError('READINESS_OUTPUT_PROTECTED');
    }
    const directory = fs.statSync(parent);
    return { input, source, target: {
      basename: path.basename(resolved), parent, parentDevice: directory.dev, parentInode: directory.ino,
      // Both diagnostics accept absolute outputs outside cwd and pin their original parent.
      workspaceRoot: parent, protectedDirectories: [], sourceFiles: source ? [source] : [],
      expected: existing ? { device: existing.dev, inode: existing.ino } : undefined,
    } };
  } catch (error: unknown) {
    if (error instanceof ReadinessOutputError) throw error;
    throw new ReadinessOutputError('READINESS_OUTPUT_WRITE_FAILED');
  }
}

export function writeReadinessOutput(output: ReadinessOutput, content: string): void {
  try {
    // The descriptor writer pins the directory with chdir, which Node forbids
    // on worker threads. Use the same checks in a main thread with its own cwd.
    if (!isMainThread) {
      execFileSync(process.execPath, ['-e',
        "require(process.argv[1]).writeReadinessOutput(...JSON.parse(require('node:fs').readFileSync(0, 'utf8')))",
        __filename,
      ], { input: JSON.stringify([output, content]), env: {}, stdio: ['pipe', 'ignore', 'ignore'], timeout: 10000 });
      return;
    }
    const current = inputStat(output.input);
    if (output.source ? !current || !sameFile(current, output.source) : current !== undefined) {
      throw new Error('input changed');
    }
    writeSafeOutput(output.target, content);
  } catch {
    throw new ReadinessOutputError('READINESS_OUTPUT_WRITE_FAILED');
  }
}
