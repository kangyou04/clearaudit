/**
 * Stage 2 Multi-Engine Security Orchestrator
 * Strictly enforces:
 *  1. Verified domain ownership + explicit legal consent before running
 *  2. Zero-overlap role separation across engines:
 *     - stage1-passive (Built-in): TLS, HTTPS redirect, Observatory headers, DNS SPF/DMARC, robots.txt
 *     - deep-crawler   (Built-in): Multi-page sitemap/link HTML & cookie audit
 *     - nuclei         (MIT):      Known CVEs, exposed files (.env/.git/backups), CMS misconfigs (excludes ssl/headers/dns)
 *     - trivy          (Apache-2): Optional Git repo / dependency CVE & secret scan
 *     - strix          (Apache-2): AI deep auth/business-logic verification (fed prior context to skip trivial checks)
 */

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { scanDomain, normalizeDomain } from '../scanner.mjs';
import { isDomainVerified, appendConsentLedger } from './ownership.mjs';
import { runDeepPassiveCrawl, sanitizeSessionCookie } from './site-crawler.mjs';
import {
  convertStage1ToFindings,
  deduplicateFindings,
  buildSarifReport,
} from './deduplicator.mjs';
import { scanDirectoryLockfilesWithOsv } from '../stage3/osv-dep-scanner.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..', '..');

const LOCAL_BIN_CANDIDATES = {
  nuclei: [path.join(PROJECT_ROOT, 'tools', 'nuclei', 'nuclei.exe')],
  trivy: [
    path.join(PROJECT_ROOT, 'tools', 'trivy', 'trivy.exe'),
    path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links', 'trivy.exe'),
    path.join(
      process.env.LOCALAPPDATA || '',
      'Microsoft',
      'WinGet',
      'Packages',
      'AquaSecurity.Trivy_Microsoft.Winget.Source_8wekyb3d8bbwe',
      'trivy.exe'
    ),
  ],
  strix: [path.join(PROJECT_ROOT, '.venv-strix', 'Scripts', 'strix.exe')],
};

async function fileExists(p) {
  if (!p) return false;
  try {
    const st = await fs.stat(p);
    return st.isFile();
  } catch {
    return false;
  }
}

async function checkBinaryExists(cmd) {
  for (const candidate of LOCAL_BIN_CANDIDATES[cmd] || []) {
    if (await fileExists(candidate)) {
      return { installed: true, path: candidate };
    }
  }
  const locator = process.platform === 'win32' ? 'where' : 'which';
  try {
    const { stdout } = await execFileAsync(locator, [cmd], { timeout: 3000 });
    const first = stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean);
    return { installed: Boolean(first), path: first || null };
  } catch {
    return { installed: false, path: null };
  }
}

/**
 * Inspect real runtime availability of every Stage 2 engine on this machine.
 */
export async function detectEngineStatus() {
  const [docker, nuclei, trivy, strix] = await Promise.all([
    checkBinaryExists('docker'),
    checkBinaryExists('nuclei'),
    checkBinaryExists('trivy'),
    checkBinaryExists('strix'),
  ]);

  return {
    engines: [
      {
        id: 'stage1-passive',
        name: '기본 비침투 엔진 (내장)',
        license: '자체 구현',
        role: 'TLS 인증서, Observatory 헤더, DNS SPF/DMARC, robots.txt',
        installed: true,
        apiCost: '0원',
      },
      {
        id: 'deep-crawler',
        name: '다중 페이지 정적 크롤러 (내장)',
        license: '자체 구현',
        role: 'sitemap + 하위 페이지(로그인·주문 등) HTML/폼/API키/쿠키 전수 검사',
        installed: true,
        apiCost: '0원',
      },
      {
        id: 'nuclei',
        name: 'ProjectDiscovery Nuclei',
        license: 'MIT',
        role: '알려진 CVE, 노출 파일(.env/.git/백업), CMS 오설정 (SSL/헤더 태그 제외해 중복 차단)',
        installed: nuclei.installed,
        path: nuclei.path,
        apiCost: '0원',
        installHint: 'winget install ProjectDiscovery.Nuclei (또는 GitHub Releases 바이너리)',
      },
      {
        id: 'trivy',
        name: 'Aqua Trivy',
        license: 'Apache-2.0',
        role: '선택형 Git 저장소 의존성 CVE · 하드코딩 시크릿 정밀 검사',
        installed: trivy.installed,
        path: trivy.path,
        apiCost: '0원',
        installHint: 'winget install AquaSecurity.Trivy',
      },
      {
        id: 'strix',
        name: 'Strix AI (usestrix/strix)',
        license: 'Apache-2.0',
        role: '인증 우회 · 비즈니스 로직 심층 검증 (선행 엔진 결과를 전달받아 중복 생략)',
        installed: strix.installed && docker.installed,
        dockerReady: docker.installed,
        path: strix.path,
        apiCost: 'LLM API 종량제 (예산 상한 필수)',
        installHint: 'pip install strix-agent (Docker 실행 필요)',
      },
    ],
  };
}

/**
 * Nuclei adapter — excludes ssl/headers/dns tags so it never duplicates Stage 1.
 */
async function runNucleiAdapter(hostname, sessionCookie = '') {
  const bin = await checkBinaryExists('nuclei');
  if (!bin.installed) {
    return {
      engine: 'nuclei',
      status: 'skipped_not_installed',
      message: 'Nuclei 바이너리가 설치되어 있지 않아 건너뛰었습니다. 설치 즉시 자동 연동됩니다.',
      findings: [],
    };
  }

  try {
    const templatesRoot = path.join(PROJECT_ROOT, 'tools', 'nuclei-templates');
    const expDir = path.join(templatesRoot, 'http', 'exposures');
    const focusedDirs = ['configs', 'files', 'backups'].map((d) => path.join(expDir, d));
    const existingDirs = [];
    for (const d of focusedDirs) {
      if (await fs.stat(d).then((s) => s.isDirectory()).catch(() => false)) {
        existingDirs.push(d);
      }
    }

    const args = [
      '-u',
      `https://${hostname}`,
      '-ud',
      templatesRoot,
      '-severity',
      'high,critical',
      '-etags',
      'ssl,headers,dns,dos,fuzz,intrusive',
      '-duc',
      '-no-interactsh',
      '-rate-limit',
      '80',
      '-c',
      '30',
      '-timeout',
      '3',
      '-retries',
      '0',
      '-jsonl',
      '-silent',
    ];
    for (const d of existingDirs) {
      args.push('-t', d);
    }
    if (sessionCookie) {
      args.push('-H', `Cookie: ${sessionCookie}`);
    }

    const { stdout } = await execFileAsync(bin.path || 'nuclei', args, { timeout: 300_000, maxBuffer: 4 * 1024 * 1024 });
    const findings = [];
    for (const line of stdout.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const obj = JSON.parse(line);
        findings.push({
          source: 'nuclei',
          severity: obj.info?.severity || 'medium',
          category: 'CVE · 노출 파일 · 오설정 (Nuclei)',
          title: obj.info?.name || obj['template-id'] || 'Nuclei 탐지 항목',
          location: obj['matched-at'] || `https://${hostname}`,
          evidence: obj['template-id'] || '',
          remediation: obj.info?.remediation || obj.info?.description || '해당 템플릿 권고사항에 따라 패치하거나 접근을 차단하세요.',
          fingerprint: `nuclei:${obj['template-id'] || obj.info?.name}`,
        });
      } catch {
        // skip non-JSON line
      }
    }
    return { engine: 'nuclei', status: 'completed', message: `${findings.length}건 탐지`, findings };
  } catch (err) {
    const detail = (err?.stderr || err?.message || 'Nuclei 실행 실패').toString().trim().slice(0, 220);
    return {
      engine: 'nuclei',
      status: 'error',
      message: err?.killed ? 'Nuclei 점검이 제한 시간(150초)을 초과했습니다.' : detail,
      findings: [],
    };
  }
}

async function isDockerDaemonRunning() {
  try {
    await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], { timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Strix adapter — runs only if explicitly requested AND strix + running Docker daemon are available.
 */
async function runStrixAdapter(hostname, priorSummary) {
  const [strix, docker] = await Promise.all([checkBinaryExists('strix'), checkBinaryExists('docker')]);
  if (!strix.installed || !docker.installed) {
    return {
      engine: 'strix',
      status: 'skipped_not_installed',
      message: !docker.installed
        ? 'Docker가 설치되지 않아 Strix 심층 점검을 건너뛰었습니다.'
        : 'Strix CLI가 설치되어 있지 않아 건너뛰었습니다. 설치 및 API 키 설정 후 자동 연동됩니다.',
      findings: [],
    };
  }

  const dockerUp = await isDockerDaemonRunning();
  if (!dockerUp) {
    return {
      engine: 'strix',
      status: 'skipped_docker_stopped',
      message: 'Docker Desktop이 현재 꺼져 있어 Strix를 건너뛰었습니다. 바탕화면에서 Docker Desktop을 실행한 뒤 다시 시도해 주세요.',
      findings: [],
    };
  }

  // Pass prior findings context so Strix skips trivial checks and saves tokens
  const instruction =
    `Focus strictly on authentication, authorization, and business logic flaws. ` +
    `Skip SSL/TLS, security headers, DNS SPF/DMARC, and robots.txt (already verified: ${priorSummary}).`;

  try {
    const { stdout } = await execFileAsync(
      strix.path || 'strix',
      [
        '-t',
        `https://${hostname}`,
        '-n',
        '-m',
        'quick',
        '--max-budget',
        String(process.env.STRIX_MAX_BUDGET_USD || '2'),
        '--instruction',
        instruction,
      ],
      { timeout: 300_000, maxBuffer: 4 * 1024 * 1024 }
    );
    return {
      engine: 'strix',
      status: 'completed',
      message: 'Strix 빠른 심층 점검 완료',
      rawOutputSnippet: stdout.slice(0, 1200),
      findings: [],
    };
  } catch (err) {
    return {
      engine: 'strix',
      status: 'error',
      message: err?.message || 'Strix 실행 중 오류 발생',
      findings: [],
    };
  }
}

/**
 * Strictly validate an optional public GitHub/GitLab repository URL before passing to Trivy.
 */
export function validateRepoUrl(rawUrl) {
  const raw = String(rawUrl || '').trim();
  if (!raw) return null;
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('올바른 Git 저장소 URL 형식이 아닙니다. 예: https://github.com/owner/repo');
  }
  if (u.protocol !== 'https:') {
    throw new Error('보안상 https:// Git 저장소 주소만 지원합니다.');
  }
  const allowedHosts = ['github.com', 'gitlab.com'];
  if (!allowedHosts.includes(u.hostname.toLowerCase())) {
    throw new Error('현재는 공개 GitHub(github.com) 또는 GitLab(gitlab.com) 저장소 URL만 지원합니다.');
  }
  const cleanPath = u.pathname.replace(/\/+$/, '').replace(/\.git$/i, '');
  if (!/^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleanPath)) {
    throw new Error('저장소 경로는 https://github.com/계정/저장소명 형식이어야 합니다.');
  }
  return `https://${u.hostname.toLowerCase()}${cleanPath}`;
}

const tempZipRegistry = new Map(); // uploadId -> { workDir, zipPath, filename, sizeBytes, createdAt, timer }
const MAX_ZIP_BYTES = 30 * 1024 * 1024; // 30MB compressed
const MAX_ZIP_UNCOMPRESSED_BYTES = 150 * 1024 * 1024; // 150MB Zip-Bomb cap
const MAX_ZIP_ENTRIES = 2500;
const TEMP_ZIP_TTL_MS = 10 * 60 * 1000; // 10 minutes auto-expiry

/**
 * Pure validator for `unzip -l` output on macOS/Linux to block Zip-Slip and Zip-Bomb
 * before extracting any files.
 */
export function validateUnixZipListing(listOutput) {
  const lines = String(listOutput || '').split(/\r?\n/);
  let entryCount = 0;
  let totalBytes = 0;

  for (const line of lines) {
    // Standard `unzip -l` entry line: "  12345  2026-01-01 12:00   path/to/file.js"
    const m = line.match(/^\s*(\d+)\s+\d{2,4}[-/]\d{2}[-/]\d{2,4}\s+\d{2}:\d{2}\s+(.+)$/);
    if (!m) continue;
    const size = Number(m[1]) || 0;
    const entryName = m[2].trim();
    entryCount += 1;
    if (entryCount > MAX_ZIP_ENTRIES) {
      throw new Error(`ZIP 파일 내 항목 수가 너무 많습니다(최대 ${MAX_ZIP_ENTRIES}개).`);
    }
    if (/(^|[\\/])\.\.([\\/]|$)|^[\\/]|^[A-Za-z]:/.test(entryName)) {
      throw new Error('위험한 경로(Zip-Slip)가 포함된 ZIP 파일입니다.');
    }
    totalBytes += size;
    if (totalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error('압축 해제 용량이 150MB 제한을 초과합니다(Zip-Bomb 차단).');
    }
  }
  return { entryCount, totalBytes };
}

async function cleanupStagedZip(uploadId) {
  const entry = tempZipRegistry.get(uploadId);
  if (!entry) return;
  if (entry.timer) clearTimeout(entry.timer);
  tempZipRegistry.delete(uploadId);
  await fs.rm(entry.workDir, { recursive: true, force: true }).catch(() => {});
}

/**
 * Save an uploaded .zip buffer to an isolated temp directory (validated ZIP magic bytes + 10m TTL).
 */
export async function stageUploadedZip({ filename, buffer }) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_ZIP_BYTES) {
    throw new Error('ZIP 파일 크기는 1바이트 이상 30MB 이하여야 합니다.');
  }
  if (bytes.byteLength < 4 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) {
    throw new Error('유효한 ZIP 파일(.zip)이 아닙니다.');
  }

  const uploadId = crypto.randomBytes(8).toString('hex');
  const workDir = path.join(os.tmpdir(), `smb-sec-zip-${uploadId}`);
  await fs.mkdir(workDir, { recursive: true });
  const zipPath = path.join(workDir, 'source.zip');
  await fs.writeFile(zipPath, bytes);

  const safeName = path.basename(String(filename || 'source.zip')).slice(0, 120);
  const timer = setTimeout(() => {
    cleanupStagedZip(uploadId);
  }, TEMP_ZIP_TTL_MS);
  if (typeof timer.unref === 'function') timer.unref();

  tempZipRegistry.set(uploadId, {
    workDir,
    zipPath,
    filename: safeName,
    sizeBytes: bytes.byteLength,
    createdAt: Date.now(),
    timer,
  });

  return { uploadId, filename: safeName, sizeBytes: bytes.byteLength };
}

function parseTrivyResults(parsed, label) {
  const findings = [];
  for (const res of parsed.Results || []) {
    const target = res.Target || label;
    for (const v of res.Vulnerabilities || []) {
      findings.push({
        source: 'trivy',
        severity: String(v.Severity || 'high').toLowerCase(),
        category: '소스코드 의존성 취약점 (Trivy CVE)',
        title: `${v.PkgName} (${v.InstalledVersion}): ${v.VulnerabilityID}`,
        location: `${label} (${target})`,
        evidence: v.Title || v.VulnerabilityID,
        remediation: v.FixedVersion
          ? `${v.PkgName} 패키지를 ${v.FixedVersion} 이상 버전으로 업데이트하세요.`
          : '해당 패키지의 최신 보안 패치 또는 대체 라이브러리 적용을 검토하세요.',
        fingerprint: `trivy-cve:${v.VulnerabilityID}:${v.PkgName}`,
      });
    }
    for (const s of res.Secrets || []) {
      findings.push({
        source: 'trivy',
        severity: String(s.Severity || 'critical').toLowerCase(),
        category: '저장소 시크릿·키 노출 (Trivy)',
        title: `${s.Title || s.RuleID} 노출 의심`,
        location: `${label} (${target}:${s.StartLine || 1})`,
        evidence: s.RuleID || s.Category || 'secret',
        remediation: '노출된 시크릿·키를 즉시 폐기·재발급하고 환경변수로 분리하세요.',
        fingerprint: `trivy-secret:${s.RuleID}:${target}:${s.StartLine || 0}`,
      });
    }
  }
  return findings;
}

/**
 * Trivy adapter — scans either an optional public Git repo OR an uploaded .zip (fs scan + immediate delete).
 * Zero overlap with live web scanners.
 */
async function runTrivyAdapter({ repoUrl, zipUploadId }) {
  const zipEntry = zipUploadId ? tempZipRegistry.get(zipUploadId) : null;
  if (!repoUrl && !zipEntry) {
    return {
      engine: 'trivy',
      status: 'skipped_no_source',
      message: '소스코드(Git URL 또는 .zip)가 입력되지 않아 Trivy 코드 점검을 건너뛰었습니다.',
      findings: [],
    };
  }
  const bin = await checkBinaryExists('trivy');
  if (!bin.installed && !zipEntry) {
    return {
      engine: 'trivy',
      status: 'skipped_not_installed',
      message: 'Trivy가 설치되어 있지 않아 Git 원격 점검을 건너뛰었습니다. (ZIP 업로드 또는 GitHub 사전 점검 탭에서는 Trivy 없이 내장 OSV CVE 점검이 자동 동작합니다.)',
      findings: [],
    };
  }

  // Case A: Uploaded .zip source archive (Zip-Slip/Bomb pre-check -> extract -> Trivy or Built-in OSV/Static -> immediate cleanup)
  if (zipEntry) {
    const extractDir = path.join(zipEntry.workDir, 'extracted');
    try {
      await fs.mkdir(extractDir, { recursive: true });
      if (process.platform === 'win32') {
        const escapedZip = zipEntry.zipPath.replace(/'/g, "''");
        const escapedOut = extractDir.replace(/'/g, "''");
        const psScript = [
          'Add-Type -AssemblyName System.IO.Compression.FileSystem;',
          `$z = [System.IO.Compression.ZipFile]::OpenRead('${escapedZip}');`,
          'try {',
          `  if ($z.Entries.Count -gt ${MAX_ZIP_ENTRIES}) { throw 'ZIP 파일 내 항목 수가 너무 많습니다(최대 ${MAX_ZIP_ENTRIES}개).' }`,
          '  [long]$total = 0;',
          '  foreach ($e in $z.Entries) {',
          '    if ($e.FullName -match "(^|[\\\\/])\\.\\.([\\\\/]|$)|^[\\\\/]|^[A-Za-z]:") { throw "위험한 경로(Zip-Slip)가 포함된 ZIP 파일입니다." }',
          '    $total += $e.Length;',
          `    if ($total -gt ${MAX_ZIP_UNCOMPRESSED_BYTES}) { throw "압축 해제 용량이 150MB 제한을 초과합니다(Zip-Bomb 차단)." }`,
          '  }',
          '} finally { $z.Dispose() }',
          `Expand-Archive -LiteralPath '${escapedZip}' -DestinationPath '${escapedOut}' -Force`,
        ].join(' ');
        await execFileAsync('powershell.exe', ['-NoProfile', '-Command', psScript], { timeout: 60_000 });
      } else {
        const { stdout: listOut } = await execFileAsync('unzip', ['-l', zipEntry.zipPath], {
          timeout: 30_000,
          maxBuffer: 4 * 1024 * 1024,
        });
        validateUnixZipListing(listOut);
        await execFileAsync('unzip', ['-qq', zipEntry.zipPath, '-d', extractDir], { timeout: 60_000 });
      }

      if (bin.installed) {
        const args = [
          'fs',
          '--scanners',
          'vuln,secret',
          '--severity',
          'HIGH,CRITICAL',
          '--format',
          'json',
          '--quiet',
          extractDir,
        ];
        const { stdout } = await execFileAsync(bin.path || 'trivy', args, { timeout: 180_000, maxBuffer: 8 * 1024 * 1024 });
        const parsed = JSON.parse(stdout || '{}');
        const findings = parseTrivyResults(parsed, zipEntry.filename);

        return {
          engine: 'trivy',
          status: 'completed',
          message: `업로드 ZIP(${zipEntry.filename}) 코드·시크릿 점검 완료 후 임시 파일 즉시 삭제 (${findings.length}건 탐지)`,
          findings,
        };
      }

      // Trivy 미설치 시 내장 OSV 락파일 CVE + 정적 보안 설정 점검 폴백
      const { scanDirectoryStaticSecurity } = await import('../stage3/github-scanner.mjs');
      const [osvRes, staticRes] = await Promise.all([
        scanDirectoryLockfilesWithOsv(extractDir, zipEntry.filename),
        scanDirectoryStaticSecurity(extractDir, zipEntry.filename),
      ]);
      const findings = [...osvRes.findings, ...staticRes.findings];
      return {
        engine: 'trivy',
        status: 'completed',
        message: `업로드 ZIP(${zipEntry.filename}) 내장 OSV·정적 보안 점검 완료 후 임시 파일 즉시 삭제 (${findings.length}건 탐지 · Trivy 미설치 자동 폴백)`,
        findings,
      };
    } catch (err) {
      const detail = (err?.stderr || err?.message || 'ZIP 소스코드 점검 실패').toString().trim().slice(0, 220);
      return {
        engine: 'trivy',
        status: 'error',
        message: err?.killed ? 'ZIP 소스코드 점검이 제한 시간(180초)을 초과했습니다.' : detail,
        findings: [],
      };
    } finally {
      await cleanupStagedZip(zipUploadId);
    }
  }

  // Case B: Public GitHub / GitLab repo URL
  try {
    const args = [
      'repo',
      '--scanners',
      'vuln,secret',
      '--severity',
      'HIGH,CRITICAL',
      '--format',
      'json',
      '--quiet',
      repoUrl,
    ];
    const { stdout } = await execFileAsync(bin.path || 'trivy', args, { timeout: 180_000, maxBuffer: 8 * 1024 * 1024 });
    const parsed = JSON.parse(stdout || '{}');
    const findings = parseTrivyResults(parsed, repoUrl);

    return {
      engine: 'trivy',
      status: 'completed',
      message: `저장소(${repoUrl}) 의존성·시크릿 점검 완료 (${findings.length}건 탐지)`,
      findings,
    };
  } catch (err) {
    const detail = (err?.stderr || err?.message || 'Trivy 실행 실패').toString().trim().slice(0, 220);
    return {
      engine: 'trivy',
      status: 'error',
      message: err?.killed ? 'Trivy 저장소 점검이 제한 시간(180초)을 초과했습니다.' : detail,
      findings: [],
    };
  }
}

/**
 * Compare current Stage 2 report against the most recent previous report for the same domain.
 */
export function compareWithPreviousReport(previousReport, currentReport) {
  if (!previousReport) return null;

  const prevIds = new Map();
  for (const f of previousReport.findings || []) {
    const key = `${f.category}||${f.location}||${f.title}`;
    prevIds.set(key, f);
  }
  const currIds = new Map();
  for (const f of currentReport.findings || []) {
    const key = `${f.category}||${f.location}||${f.title}`;
    currIds.set(key, f);
  }

  const resolved = [];
  for (const [k, f] of prevIds.entries()) {
    if (!currIds.has(k)) resolved.push(f.title);
  }
  const newlyAdded = [];
  for (const [k, f] of currIds.entries()) {
    if (!prevIds.has(k)) newlyAdded.push(f.title);
  }

  return {
    previousCheckedAt: previousReport.checkedAt,
    previousScore: previousReport.baselineScore,
    currentScore: currentReport.baselineScore,
    scoreDelta: (currentReport.baselineScore ?? 0) - (previousReport.baselineScore ?? 0),
    resolvedCount: resolved.length,
    resolvedTitles: resolved.slice(0, 10),
    newCount: newlyAdded.length,
    newTitles: newlyAdded.slice(0, 10),
  };
}

/**
 * List saved Stage 2 reports from data/reports/ (newest first).
 */
export async function listSavedReports(limit = 20) {
  const reportsDir = path.join(PROJECT_ROOT, 'data', 'reports');
  try {
    const files = (await fs.readdir(reportsDir))
      .filter((f) => f.endsWith('.json'))
      .sort()
      .reverse()
      .slice(0, limit);

    const summaries = [];
    for (const file of files) {
      try {
        const raw = await fs.readFile(path.join(reportsDir, file), 'utf-8');
        const data = JSON.parse(raw);
        summaries.push({
          filename: file,
          hostname: data.hostname,
          checkedAt: data.checkedAt,
          baselineScore: data.baselineScore,
          baselineGrade: data.baselineGrade,
          scannedPagesCount: data.scannedPagesCount,
          findingsCount: (data.findings || []).length,
          severityCounts: data.severityCounts,
        });
      } catch {
        // skip corrupted file
      }
    }
    return summaries;
  } catch {
    return [];
  }
}

export async function loadSavedReport(filename) {
  const clean = path.basename(String(filename || ''));
  if (!clean.endsWith('.json')) {
    throw new Error('올바른 리포트 파일명이 아닙니다.');
  }
  const full = path.join(PROJECT_ROOT, 'data', 'reports', clean);
  const raw = await fs.readFile(full, 'utf-8');
  return JSON.parse(raw);
}

async function findLatestReportForDomain(hostname) {
  const reportsDir = path.join(PROJECT_ROOT, 'data', 'reports');
  try {
    const prefix = `${hostname}_`;
    const files = (await fs.readdir(reportsDir))
      .filter((f) => f.startsWith(prefix) && f.endsWith('.json'))
      .sort()
      .reverse();
    if (files.length === 0) return null;
    const raw = await fs.readFile(path.join(reportsDir, files[0]), 'utf-8');
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Execute Stage 2 Authorized Deep Assessment Pipeline.
 */
export async function runStage2Assessment({
  domain,
  repoUrl = '',
  zipUploadId = null,
  sessionCookie = '',
  agreedTerms = false,
  selectedEngines = ['stage1-passive', 'deep-crawler', 'nuclei', 'trivy', 'strix'],
  maxPages = 100,
  requesterIp = 'local',
  onProgress = null,
}) {
  const reportProgress = (pct, stepLabel) => {
    if (typeof onProgress === 'function') {
      try {
        onProgress({ pct, stepLabel, timestamp: new Date().toISOString() });
      } catch {
        // ignore callback error
      }
    }
  };

  const hostname = normalizeDomain(domain);
  const cleanRepoUrl = validateRepoUrl(repoUrl);
  const cleanCookie = sanitizeSessionCookie(sessionCookie);

  if (!agreedTerms) {
    throw new Error('법적 책임 및 본인 소유 사이트 확인 동의에 체크해야 2단계 정밀 진단을 실행할 수 있습니다.');
  }

  const verification = isDomainVerified(hostname);
  if (!verification.verified) {
    throw new Error(
      `도메인(${hostname})의 소유권 인증이 완료되지 않았습니다. 먼저 DNS TXT, 메타태그, 또는 인증 파일로 소유권을 확인해 주세요.`
    );
  }

  const previousReport = await findLatestReportForDomain(hostname);
  const startedAt = Date.now();
  const enabled = new Set(selectedEngines);

  reportProgress(5, '법적 동의 감사 로그 기록 및 진단 초기화 중...');
  await appendConsentLedger({
    hostname,
    method: verification.method,
    requesterIp,
    engines: Array.from(enabled),
    agreedTerms: true,
  });

  const engineRuns = [];
  const rawFindings = [];

  // 1. Stage 1 baseline (domain-wide TLS, headers, DNS, robots.txt)
  reportProgress(15, '[1/5] 기본 10항목(SSL·헤더·DNS·robots.txt) 점검 중...');
  const stage1 = await scanDomain(hostname);
  engineRuns.push({
    engine: 'stage1-passive',
    status: 'completed',
    message: `기본 10항목 점검 완료 (${stage1.score}점 / ${stage1.grade}등급)`,
  });
  rawFindings.push(...convertStage1ToFindings(stage1));

  // 2. Deep Full-Site BFS Crawler (sitemap + multi-depth links + auto SPA headless + optional session cookie)
  let scannedPages = ['/'];
  if (enabled.has('deep-crawler')) {
    reportProgress(32, '[2/5] 전체 페이지 자동 탐색(SPA·패턴 중복 제거) 크롤링 중...');
    const crawl = await runDeepPassiveCrawl(hostname, {
      maxPages: Math.min(200, Math.max(5, Number(maxPages) || 100)),
      sessionCookie: cleanCookie,
    });
    scannedPages = crawl.scannedPages;
    const notes = [];
    if (crawl.spaRendered) notes.push('SPA 자동 렌더링 적용');
    if (crawl.authenticatedMode) notes.push('로그인 세션 적용');
    if (crawl.skippedPatternDuplicates > 0) notes.push(`반복 패턴 ${crawl.skippedPatternDuplicates}건 스마트 생략`);
    engineRuns.push({
      engine: 'deep-crawler',
      status: 'completed',
      message: `전체 탐색 ${crawl.scannedPagesCount}개 고유 페이지 심층 분석 완료 (${crawl.findings.length}건 발견${notes.length ? `, ${notes.join(' · ')}` : ''})`,
    });
    rawFindings.push(...crawl.findings);
  }

  // 3. Nuclei (CVEs, exposed files, misconfigs — excludes ssl/headers/dns)
  if (enabled.has('nuclei')) {
    reportProgress(55, '[3/5] Nuclei 고위험 노출 파일(.env·.git·백업)·오설정 정밀 점검 중...');
    const nucleiRes = await runNucleiAdapter(hostname, cleanCookie);
    engineRuns.push({ engine: nucleiRes.engine, status: nucleiRes.status, message: nucleiRes.message });
    rawFindings.push(...nucleiRes.findings);
  }

  // 4. Trivy (Optional Git repo OR uploaded .zip CVE & secret scan — zero overlap with live web scanners)
  if (enabled.has('trivy')) {
    reportProgress(75, '[4/5] Trivy 소스코드 의존성·시크릿 점검 확인 중...');
    const trivyRes = await runTrivyAdapter({ repoUrl: cleanRepoUrl, zipUploadId });
    engineRuns.push({ engine: trivyRes.engine, status: trivyRes.status, message: trivyRes.message });
    rawFindings.push(...trivyRes.findings);
  }

  // 5. Strix AI Deep Audit (fed prior summary to avoid duplicate token burn)
  if (enabled.has('strix')) {
    reportProgress(88, '[5/5] Strix AI 인증·비즈니스 로직 심층 점검 확인 중...');
    const priorSummary = `${stage1.score}pts, ${rawFindings.length} preliminary findings`;
    const strixRes = await runStrixAdapter(hostname, priorSummary);
    engineRuns.push({ engine: strixRes.engine, status: strixRes.status, message: strixRes.message });
    rawFindings.push(...strixRes.findings);
  }

  reportProgress(95, '다중 엔진 결과 중복 제거, 이전 이력 비교 및 SARIF 생성 중...');

  // 6. Deduplicate & normalize across all engines
  const dedup = deduplicateFindings(rawFindings);
  const sarif = buildSarifReport({ hostname, findings: dedup.findings });

  const report = {
    hostname,
    repoUrl: cleanRepoUrl,
    verificationMethod: verification.method,
    checkedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    platforms: stage1.platforms,
    baselineScore: stage1.score,
    baselineGrade: stage1.grade,
    scannedPagesCount: scannedPages.length,
    scannedPages,
    engineRuns,
    severityCounts: dedup.severityCounts,
    rawFindingsCount: dedup.rawCount,
    deduplicatedCount: dedup.deduplicatedCount,
    findings: dedup.findings,
    vendorRequestMessage: stage1.requestMessage,
    sarif,
  };

  report.comparison = compareWithPreviousReport(previousReport, report);

  try {
    const reportsDir = path.join(PROJECT_ROOT, 'data', 'reports');
    await fs.mkdir(reportsDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const savedPath = path.join(reportsDir, `${hostname}_${stamp}.json`);
    await fs.writeFile(savedPath, JSON.stringify(report, null, 2), 'utf-8');
    report.savedReportPath = savedPath;
  } catch {
    // Non-fatal if disk write fails
  }

  return report;
}
