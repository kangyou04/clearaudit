/**
 * Zero-Dependency Multi-Ecosystem Lockfile Parser & OSV CVE Scanner
 * Inspired by Cloudflare's security-audit-skill deps/scan-deps.cjs (MIT License).
 *
 * Parses locked dependency versions statically (zero code execution) across 14 lockfile formats:
 *   - npm (package-lock.json, npm-shrinkwrap.json)
 *   - pnpm (pnpm-lock.yaml)
 *   - yarn (yarn.lock)
 *   - Bun (bun.lock)
 *   - Python (requirements*.txt, poetry.lock, uv.lock, Pipfile.lock)
 *   - Go (go.mod)
 *   - Rust (Cargo.lock)
 *   - Java (pom.xml, gradle.lockfile)
 *   - PHP (composer.lock)
 *   - Ruby (Gemfile.lock)
 *
 * Queries the free public OSV Batch API (https://api.osv.dev/v1/querybatch)
 * so ClearAudit users get CVE detection even without installing Trivy.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { safeReadTextFile } from './safe-fs.mjs';

const MAX_LOCKFILE_BYTES = 4 * 1024 * 1024; // 4MB per lockfile
const MAX_PACKAGES_TO_QUERY = 250;
const OSV_BATCH_ENDPOINT = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_ENDPOINT = 'https://api.osv.dev/v1/vulns/';
const OSV_TIMEOUT_MS = 12_000;

export function parsePackageLockJson(content, sourceFile = 'package-lock.json') {
  const pkgs = [];
  const seen = new Set();
  let data;
  try {
    data = JSON.parse(content);
  } catch {
    return pkgs;
  }

  // lockfileVersion 2/3 (`packages` map)
  if (data && typeof data.packages === 'object' && data.packages) {
    for (const [pkgPath, info] of Object.entries(data.packages)) {
      if (!pkgPath || !info || typeof info.version !== 'string') continue;
      const idx = pkgPath.lastIndexOf('node_modules/');
      const name = info.name || (idx >= 0 ? pkgPath.slice(idx + 'node_modules/'.length) : '');
      if (!name || !info.version) continue;
      const key = `npm:${name}@${info.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      pkgs.push({ ecosystem: 'npm', name, version: info.version, sourceFile });
    }
  }

  // lockfileVersion 1 (`dependencies` tree)
  function walkDeps(deps) {
    if (!deps || typeof deps !== 'object') return;
    for (const [name, info] of Object.entries(deps)) {
      if (!info || typeof info !== 'object') continue;
      if (typeof info.version === 'string' && info.version && !info.version.startsWith('file:')) {
        const key = `npm:${name}@${info.version}`;
        if (!seen.has(key)) {
          seen.add(key);
          pkgs.push({ ecosystem: 'npm', name, version: info.version, sourceFile });
        }
      }
      if (info.dependencies) walkDeps(info.dependencies);
    }
  }
  if (pkgs.length === 0 && data && data.dependencies) {
    walkDeps(data.dependencies);
  }

  return pkgs;
}

export function parsePnpmLockYaml(content, sourceFile = 'pnpm-lock.yaml') {
  const pkgs = [];
  const seen = new Set();
  const lines = String(content || '').split(/\r?\n/);
  let inPackages = false;

  for (const line of lines) {
    if (/^packages:\s*$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^[A-Za-z0-9_-]+:/.test(line)) {
      inPackages = false;
      continue;
    }
    if (!inPackages) continue;
    // Matches v6/v9 keys like `  /@scope/pkg@1.2.3:` or `  'lodash@4.17.21':` or `  /lodash/4.17.21:`
    const m = line.match(/^\s{2}['"]?\/?((?:@[^/\s@'"]+\/)?[^/\s@('":]+)[@/]([0-9][^\s('":]*)/);
    if (m) {
      const name = m[1];
      const version = m[2].replace(/['":]+$/, '');
      const key = `npm:${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'npm', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseYarnLock(content, sourceFile = 'yarn.lock') {
  const pkgs = [];
  const seen = new Set();
  const blocks = String(content || '').split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const header = block.match(/^['"]?((?:@[^/\s@'"]+\/)?[^@\s'":,]+)@/);
    const ver = block.match(/^\s+version(?::|\s+)\s*['"]?([0-9][^'"\s]+)['"]?/m);
    if (header && ver) {
      const name = header[1];
      const version = ver[1];
      const key = `npm:${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'npm', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseRequirementsTxt(content, sourceFile = 'requirements.txt') {
  const pkgs = [];
  const seen = new Set();
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)/);
    if (m) {
      const name = m[1];
      const version = m[2];
      const key = `PyPI:${name.toLowerCase()}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'PyPI', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseGoMod(content, sourceFile = 'go.mod') {
  const pkgs = [];
  const seen = new Set();
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.replace(/\/\/.*$/, '').trim();
    const m = line.match(/^(?:require\s+)?([a-zA-Z0-9.-]+\/[^\s]+)\s+(v[0-9][^\s]*)/);
    if (m) {
      const name = m[1];
      const version = m[2];
      const key = `Go:${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'Go', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseCargoLock(content, sourceFile = 'Cargo.lock') {
  const pkgs = [];
  const seen = new Set();
  const blocks = String(content || '').split(/\[\[package\]\]/);
  for (const block of blocks.slice(1)) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
    if (name && version) {
      const key = `crates.io:${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'crates.io', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseComposerLock(content, sourceFile = 'composer.lock') {
  const pkgs = [];
  const seen = new Set();
  let data;
  try {
    data = JSON.parse(content);
  } catch {
    return pkgs;
  }
  const all = [...(data.packages || []), ...(data['packages-dev'] || [])];
  for (const p of all) {
    if (!p?.name || !p?.version) continue;
    const version = String(p.version).replace(/^v/, '');
    const key = `Packagist:${p.name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      pkgs.push({ ecosystem: 'Packagist', name: p.name, version, sourceFile });
    }
  }
  return pkgs;
}

export function parseGemfileLock(content, sourceFile = 'Gemfile.lock') {
  const pkgs = [];
  const seen = new Set();
  let inSpecs = false;
  for (const line of String(content || '').split(/\r?\n/)) {
    if (/^\s{2}specs:\s*$/.test(line)) {
      inSpecs = true;
      continue;
    }
    if (inSpecs && (/^\S/.test(line) || /^\s{2}\S/.test(line))) {
      inSpecs = false;
      continue;
    }
    if (!inSpecs) continue;
    const m = line.match(/^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9][^)]+)\)/);
    if (m) {
      const key = `RubyGems:${m[1]}@${m[2]}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'RubyGems', name: m[1], version: m[2], sourceFile });
      }
    }
  }
  return pkgs;
}

export function parsePyTomlLock(content, sourceFile = 'poetry.lock') {
  const pkgs = [];
  const seen = new Set();
  const blocks = String(content || '').split(/\[\[package\]\]/);
  for (const block of blocks.slice(1)) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
    if (name && version) {
      const key = `PyPI:${name.toLowerCase()}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'PyPI', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parsePipfileLock(content, sourceFile = 'Pipfile.lock') {
  const pkgs = [];
  const seen = new Set();
  let data;
  try {
    data = JSON.parse(content);
  } catch {
    return pkgs;
  }
  for (const section of [data.default, data.develop]) {
    if (!section || typeof section !== 'object') continue;
    for (const [name, info] of Object.entries(section)) {
      const rawVer = typeof info?.version === 'string' ? info.version.trim() : '';
      const version = rawVer.replace(/^==/, '');
      if (!name || !version || !/^[0-9]/.test(version)) continue;
      const key = `PyPI:${name.toLowerCase()}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'PyPI', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

export function parseBunLock(content, sourceFile = 'bun.lock') {
  const pkgs = [];
  const seen = new Set();
  // bun.lock is JSONC with trailing commas; match `"packages"` entries like `["lodash@4.17.21", ...]`
  const rx = /\[\s*"((?:@[^/\s"@]+\/)?[^/\s"@]+)@([0-9][^"\s]*)"\s*,/g;
  for (const m of String(content || '').matchAll(rx)) {
    const name = m[1];
    const version = m[2];
    const key = `npm:${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      pkgs.push({ ecosystem: 'npm', name, version, sourceFile });
    }
  }
  return pkgs;
}

export function parsePomXml(content, sourceFile = 'pom.xml') {
  const pkgs = [];
  const seen = new Set();
  const depRx = /<dependency>([\s\S]*?)<\/dependency>/gi;
  for (const m of String(content || '').matchAll(depRx)) {
    const body = m[1];
    const groupId = body.match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/i)?.[1];
    const artifactId = body.match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/i)?.[1];
    const version = body.match(/<version>\s*([^<\s]+)\s*<\/version>/i)?.[1];
    // Literal versions only (skip Maven ${property} or ranges)
    if (!groupId || !artifactId || !version || version.includes('$') || /[\[\](),]/.test(version)) continue;
    const name = `${groupId}:${artifactId}`;
    const key = `Maven:${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      pkgs.push({ ecosystem: 'Maven', name, version, sourceFile });
    }
  }
  return pkgs;
}

export function parseGradleLockfile(content, sourceFile = 'gradle.lockfile') {
  const pkgs = [];
  const seen = new Set();
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^=\s]+)=/);
    if (m) {
      const name = `${m[1]}:${m[2]}`;
      const version = m[3];
      const key = `Maven:${name}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({ ecosystem: 'Maven', name, version, sourceFile });
      }
    }
  }
  return pkgs;
}

/**
 * Parse any supported lockfile by its filename.
 */
export function parseLockfileContent(relPath, content) {
  const base = path.basename(relPath).toLowerCase();
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    return parsePackageLockJson(content, relPath);
  }
  if (base === 'pnpm-lock.yaml') {
    return parsePnpmLockYaml(content, relPath);
  }
  if (base === 'yarn.lock') {
    return parseYarnLock(content, relPath);
  }
  if (base === 'bun.lock') {
    return parseBunLock(content, relPath);
  }
  if (/^requirements.*\.txt$/.test(base)) {
    return parseRequirementsTxt(content, relPath);
  }
  if (base === 'poetry.lock' || base === 'uv.lock') {
    return parsePyTomlLock(content, relPath);
  }
  if (base === 'pipfile.lock') {
    return parsePipfileLock(content, relPath);
  }
  if (base === 'go.mod') {
    return parseGoMod(content, relPath);
  }
  if (base === 'cargo.lock') {
    return parseCargoLock(content, relPath);
  }
  if (base === 'pom.xml') {
    return parsePomXml(content, relPath);
  }
  if (base.endsWith('gradle.lockfile')) {
    return parseGradleLockfile(content, relPath);
  }
  if (base === 'composer.lock') {
    return parseComposerLock(content, relPath);
  }
  if (base === 'gemfile.lock') {
    return parseGemfileLock(content, relPath);
  }
  return [];
}

function isSupportedLockfile(filename) {
  const base = filename.toLowerCase();
  return (
    base === 'package-lock.json' ||
    base === 'npm-shrinkwrap.json' ||
    base === 'pnpm-lock.yaml' ||
    base === 'yarn.lock' ||
    base === 'bun.lock' ||
    /^requirements.*\.txt$/.test(base) ||
    base === 'poetry.lock' ||
    base === 'uv.lock' ||
    base === 'pipfile.lock' ||
    base === 'go.mod' ||
    base === 'cargo.lock' ||
    base === 'pom.xml' ||
    base.endsWith('gradle.lockfile') ||
    base === 'composer.lock' ||
    base === 'gemfile.lock'
  );
}

async function findLockfiles(rootDir) {
  const found = [];
  async function walk(dir, depth) {
    if (depth > 4 || found.length >= 12) return;
    const entries = await fs.readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'vendor' || entry.name === '.venv') {
        continue;
      }
      const fullPath = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        await walk(fullPath, depth + 1);
      } else if (entry.isFile() && isSupportedLockfile(entry.name)) {
        found.push({
          fullPath,
          relPath: path.relative(rootDir, fullPath).replace(/\\/g, '/'),
        });
      }
    }
  }
  await walk(rootDir, 0);
  return found;
}

function classifyOsvSeverity(vulnDetail) {
  const dbSev = String(vulnDetail?.database_specific?.severity || '').toLowerCase();
  if (dbSev === 'critical') return 'critical';
  if (dbSev === 'high') return 'high';
  if (dbSev === 'moderate' || dbSev === 'medium') return 'medium';
  if (dbSev === 'low') return 'low';
  return 'high';
}

function extractFixedVersion(vulnDetail, pkgName) {
  for (const aff of vulnDetail?.affected || []) {
    if (aff?.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    for (const r of aff?.ranges || []) {
      for (const ev of r?.events || []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return null;
}

/**
 * Query OSV public API for a list of parsed packages (batched, no install/code execution).
 */
export async function queryOsvAdvisories(packages, fetchImpl = globalThis.fetch) {
  const targets = packages.slice(0, MAX_PACKAGES_TO_QUERY);
  if (targets.length === 0) return [];

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), OSV_TIMEOUT_MS);
  let batchData;
  try {
    const res = await fetchImpl(OSV_BATCH_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'ClearAudit-OSV-Scanner/1.0' },
      body: JSON.stringify({
        queries: targets.map((p) => ({
          package: { name: p.name, ecosystem: p.ecosystem },
          version: p.version,
        })),
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`OSV API HTTP ${res.status}`);
    }
    batchData = await res.json();
  } finally {
    clearTimeout(timer);
  }

  const results = Array.isArray(batchData?.results) ? batchData.results : [];
  const hitPairs = [];
  const uniqueIds = new Set();

  for (let i = 0; i < results.length && i < targets.length; i += 1) {
    const vulns = results[i]?.vulns || [];
    for (const v of vulns) {
      if (!v?.id) continue;
      hitPairs.push({ pkg: targets[i], id: v.id });
      uniqueIds.add(v.id);
    }
  }

  if (hitPairs.length === 0) return [];

  // Fetch metadata for up to 25 unique advisories in parallel
  const detailMap = new Map();
  const idsToFetch = [...uniqueIds].slice(0, 25);
  await Promise.all(
    idsToFetch.map(async (id) => {
      const c = new AbortController();
      const t = setTimeout(() => c.abort(), 6000);
      try {
        const r = await fetchImpl(`${OSV_VULN_ENDPOINT}${encodeURIComponent(id)}`, {
          headers: { 'User-Agent': 'ClearAudit-OSV-Scanner/1.0' },
          signal: c.signal,
        });
        if (r.ok) {
          detailMap.set(id, await r.json());
        }
      } catch {
        // Fallback to basic ID info if detail lookup times out
      } finally {
        clearTimeout(t);
      }
    })
  );

  const findings = [];
  const dedup = new Set();
  for (const { pkg, id } of hitPairs) {
    const detail = detailMap.get(id);
    const cveAlias = (detail?.aliases || []).find((a) => /^CVE-/i.test(a));
    const displayId = cveAlias ? `${cveAlias} (${id})` : id;
    const dedupKey = `${pkg.ecosystem}:${pkg.name}:${cveAlias || id}`;
    if (dedup.has(dedupKey)) continue;
    dedup.add(dedupKey);

    const severity = classifyOsvSeverity(detail);
    const fixed = extractFixedVersion(detail, pkg.name);
    findings.push({
      source: 'osv',
      severity,
      category: '의존성 취약점 (내장 OSV CVE)',
      title: `${pkg.name} (${pkg.version}): ${displayId}`,
      location: pkg.sourceFile,
      evidence: (detail?.summary || displayId).slice(0, 160),
      remediation: fixed
        ? `${pkg.name} 패키지를 ${fixed} 이상 버전으로 업데이트하세요.`
        : `https://osv.dev/vulnerability/${id} 권고사항에 따라 최신 보안 패치를 적용하세요.`,
      fingerprint: `osv-cve:${cveAlias || id}:${pkg.name}`,
    });
  }

  return findings;
}

/**
 * Scan a local directory (cloned repo or extracted ZIP) for lockfile CVEs via OSV.
 */
export async function scanDirectoryLockfilesWithOsv(rootDir, label = '') {
  const lockfiles = await findLockfiles(rootDir);
  if (lockfiles.length === 0) {
    return {
      status: 'skipped',
      lockfilesCount: 0,
      packagesCount: 0,
      message: '검사 가능한 패키지 락파일(package-lock.json, requirements.txt 등)이 없습니다.',
      findings: [],
    };
  }

  const allPackages = [];
  const seen = new Set();
  for (const lf of lockfiles) {
    const content = await safeReadTextFile(rootDir, lf.fullPath, MAX_LOCKFILE_BYTES).catch(() => null);
    if (!content) continue;
    for (const p of parseLockfileContent(lf.relPath, content)) {
      const k = `${p.ecosystem}:${p.name}@${p.version}`;
      if (!seen.has(k)) {
        seen.add(k);
        allPackages.push(p);
      }
    }
  }

  if (allPackages.length === 0) {
    return {
      status: 'completed',
      lockfilesCount: lockfiles.length,
      packagesCount: 0,
      message: `락파일 ${lockfiles.length}개 확인 (고정 버전 패키지 0건)`,
      findings: [],
    };
  }

  try {
    const findings = await queryOsvAdvisories(allPackages);
    if (label) {
      for (const f of findings) {
        f.location = `${label} (${f.location})`;
      }
    }
    return {
      status: 'completed',
      lockfilesCount: lockfiles.length,
      packagesCount: allPackages.length,
      message: `내장 OSV 점검 완료 (락파일 ${lockfiles.length}개 · 패키지 ${Math.min(allPackages.length, MAX_PACKAGES_TO_QUERY)}개 조회 · ${findings.length}건 탐지)`,
      findings,
    };
  } catch (err) {
    return {
      status: 'error',
      lockfilesCount: lockfiles.length,
      packagesCount: allPackages.length,
      message: `OSV API 조회 실패(오프라인 또는 시간 초과): ${String(err?.message || '').slice(0, 120)}`,
      findings: [],
    };
  }
}
