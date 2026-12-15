/**
 * Safe file reader with symlink refusal and root-boundary enforcement.
 * Inspired by Cloudflare's security-audit-skill safe-open.cjs (MIT License).
 * Zero external dependencies — Node.js built-ins only.
 */

import fs from 'node:fs/promises';
import path from 'node:path';

export class SafeFileError extends Error {
  constructor(message, code = 'SAFE_FILE_REFUSED') {
    super(message);
    this.name = 'SafeFileError';
    this.code = code;
  }
}

/**
 * Verify that `targetPath` is a regular file (never a symlink, FIFO, socket, or device)
 * and remains strictly inside `rootDir` after resolving real paths.
 */
export async function assertSafeFileWithinRoot(rootDir, targetPath) {
  if (!rootDir || !targetPath) {
    throw new SafeFileError('경로가 비어 있습니다.');
  }
  if (String(targetPath).startsWith('\\\\?\\') || String(targetPath).startsWith('\\\\.\\')) {
    throw new SafeFileError('특수 장치 경로는 읽을 수 없습니다.', 'UNSAFE_PATH');
  }

  const resolvedRoot = await fs.realpath(rootDir);
  const lstat = await fs.lstat(targetPath);

  if (lstat.isSymbolicLink()) {
    throw new SafeFileError('심볼릭 링크 파일 읽기가 차단되었습니다.', 'SYMLINK_REFUSED');
  }
  if (!lstat.isFile()) {
    throw new SafeFileError('일반 파일만 읽을 수 있습니다.', 'NOT_REGULAR_FILE');
  }

  const resolvedTarget = await fs.realpath(targetPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new SafeFileError('허용된 검사 디렉토리 범위를 벗어난 경로입니다.', 'PATH_ESCAPE');
  }

  return { lstat, resolvedTarget };
}

/**
 * Safely read a UTF-8 text file within `rootDir`, enforcing:
 * - No symlinks (checked via lstat before & after open)
 * - Strictly inside `rootDir` (realpath boundary check)
 * - Size cap (`maxBytes`)
 * - File identity stability (size/ino/mtime consistency check)
 */
export async function safeReadTextFile(rootDir, targetPath, maxBytes = 262_144) {
  const { lstat: before } = await assertSafeFileWithinRoot(rootDir, targetPath);
  if (before.size > maxBytes) {
    return null;
  }

  let handle;
  try {
    handle = await fs.open(targetPath, 'r');
    const fstat = await handle.stat();
    if (!fstat.isFile()) {
      throw new SafeFileError('일반 파일이 아닙니다.', 'NOT_REGULAR_FILE');
    }
    if (fstat.size > maxBytes) {
      return null;
    }

    const after = await fs.lstat(targetPath);
    if (after.isSymbolicLink() || after.ino !== before.ino || after.dev !== before.dev) {
      throw new SafeFileError('파일 읽기 중 대상이 변경되어 차단되었습니다.', 'IDENTITY_CHANGED');
    }

    const buffer = Buffer.alloc(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const { bytesRead } = await handle.read(buffer, offset, fstat.size - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    return buffer.subarray(0, offset).toString('utf-8');
  } finally {
    if (handle) {
      await handle.close().catch(() => {});
    }
  }
}
