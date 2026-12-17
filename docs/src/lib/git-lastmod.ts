import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DOCS_CONTENT_ROOT = path.join(process.cwd(), 'content', 'docs');
const cache = new Map<string, Date>();

/**
 * Resolve the authentic last-modified date of a documentation MDX file using Git
 * commit history (immune to CI fresh-checkout uniform mtimes), falling back to
 * filesystem mtime when running outside a Git worktree.
 */
export function getDocLastModified(relFilePath: string | undefined, fallback: Date): Date {
  if (!relFilePath) return fallback;
  const cached = cache.get(relFilePath);
  if (cached) return cached;

  const abs = path.join(DOCS_CONTENT_ROOT, relFilePath);
  let resolved = fallback;

  try {
    const out = execFileSync('git', ['log', '-1', '--format=%cI', '--', abs], {
      cwd: process.cwd(),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000,
    }).trim();
    if (out) {
      const parsed = new Date(out);
      if (!Number.isNaN(parsed.getTime())) {
        resolved = parsed;
        cache.set(relFilePath, resolved);
        return resolved;
      }
    }
  } catch {
    // Fall back to filesystem mtime when git is unavailable or shallow
  }

  try {
    resolved = fs.statSync(abs).mtime;
  } catch {
    resolved = fallback;
  }
  cache.set(relFilePath, resolved);
  return resolved;
}
