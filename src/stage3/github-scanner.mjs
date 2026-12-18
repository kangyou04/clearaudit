/**
 * GitHub / GitLab Pre-Download Safety Scanner (Read-only static analysis + Trivy fs)
 * Never executes any code or git hooks from the scanned repository.
 * Always deletes the temporary shallow clone immediately inside `finally`.
 */

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { validateRepoUrl, detectEngineStatus } from '../stage2/orchestrator.mjs';
import { safeReadTextFile } from './safe-fs.mjs';
import { scanDirectoryLockfilesWithOsv } from './osv-dep-scanner.mjs';

const execFileAsync = promisify(execFile);

const MAX_FILES_TO_SCAN = 600;
const MAX_FILE_BYTES = 262_144; // 256KB per source file

const EXECUTABLE_EXTENSIONS = new Set([
  '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.msi', '.scr', '.com', '.pif', '.jar', '.dylib', '.so',
]);

const CODE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.bash', '.zsh',
  '.ps1', '.bat', '.cmd', '.rb', '.php', '.go', '.rs', '.java', '.yml', '.yaml',
  '.json', '.jsonc', '.toml', '.conf', '.properties', '.xml', '.config',
]);

const SUSPICIOUS_PATTERNS = [
  {
    id: 'remote-pipe-shell',
    severity: 'critical',
    category: '원격 스크립트 즉시 실행',
    title: '외부 URL을 내려받아 셸로 바로 실행하는 패턴 감지',
    rx: /(?:curl|wget)[^\n|]{3,160}\|\s*(?:sh|bash|zsh|python|node)\b|(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)[^\n|]{3,160}\|\s*(?:iex|Invoke-Expression)\b/i,
    remediation: '외부 URL의 내용을 직접 열람하기 전에는 절대 실행하지 마세요.',
  },
  {
    id: 'powershell-encoded',
    severity: 'critical',
    category: '난독화 PowerShell 실행',
    title: '인코딩된 PowerShell 명령(-EncodedCommand) 감지',
    rx: /powershell(?:\.exe)?[^\n]{0,100}(?:-e\b|-enc\b|-encodedcommand\b)/i,
    remediation: 'Base64로 숨겨진 명령을 디코딩해 내용을 직접 확인하기 전에는 실행하지 마세요.',
  },
  {
    id: 'obfuscated-eval',
    severity: 'high',
    category: '난독화 코드 실행',
    title: 'Base64/문자열 디코딩 후 동적 실행(eval/exec) 패턴 감지',
    rx: /(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(|exec\s*\(\s*base64\.b64decode\s*\(/i,
    remediation: '정상 오픈소스에서는 드문 난독화 패턴입니다. 해당 라인을 직접 확인하세요.',
  },
  {
    id: 'webhook-exfil',
    severity: 'high',
    category: '외부 웹훅 정보 전송 의심',
    title: 'Discord/Telegram 웹훅 URL 하드코딩 감지',
    rx: /https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot[0-9]+:[A-Za-z0-9_-]+)/i,
    remediation: '알림용 공식 기능이 아니라면 PC 정보 유출 통로일 수 있으니 반드시 코드를 확인하세요.',
  },
  {
    id: 'credential-theft-paths',
    severity: 'high',
    category: '민감 자격증명 경로 접근',
    title: '브라우저 비밀번호·SSH 키·AWS 자격증명 파일 접근 패턴 감지',
    rx: /(?:Login Data|Local State|\.aws\/credentials|\.ssh\/id_rsa|\.kube\/config|wallet\.dat)/i,
    remediation: '보안 도구·백업 도구가 아닌데 사용자 자격증명 경로에 접근한다면 정보 탈취 위험이 높습니다.',
  },
  {
    id: 'tls-verify-disabled',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'TLS 인증서 검증 비활성화(rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0)',
    rx: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?|verify\s*=\s*False\b/i,
    remediation: '중간자 공격(MITM)에 노출됩니다. 운영 코드에서는 TLS 인증서 검증을 반드시 활성화하세요.',
  },
  {
    id: 'cors-wildcard-credentials',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'CORS 와일드카드(*)와 자격증명(credentials: true) 동시 허용 설정 감지',
    rx: /(?:origin\s*:\s*['"]\*['"][\s\S]{0,120}credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,120}origin\s*:\s*['"]\*['"])/i,
    remediation: '인증 쿠키·토큰 탈취 위험이 있습니다. 허용할 정확한 출처(Origin) 목록을 명시하세요.',
  },
  {
    id: 'insecure-cookie-httponly',
    severity: 'medium',
    category: '프레임워크 보안 설정 결함',
    title: '쿠키 HttpOnly 옵션 비활성화(httpOnly: false) 설정 감지',
    rx: /\bhttpOnly\s*:\s*false\b/i,
    remediation: 'XSS 공격 시 세션 쿠키가 스크립트로 탈취될 수 있습니다. 인증 쿠키는 httpOnly: true로 설정하세요.',
  },
  {
    id: 'framework-debug-wildcard',
    severity: 'medium',
    category: '프레임워크 보안 설정 결함',
    title: '운영 환경 디버그 모드(DEBUG=True) 또는 전체 호스트 허용(ALLOWED_HOSTS=*) 설정 감지',
    rx: /(?:^\s*DEBUG\s*=\s*True\b[\s\S]{0,400}ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]|^\s*ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\])/m,
    remediation: '운영 배포 시 DEBUG=False로 전환하고 ALLOWED_HOSTS에 실제 서비스 도메인만 등록하세요.',
  },
  {
    id: 'vite-client-secret',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'Vite 클라이언트 노출 변수(VITE_*)에 시크릿·비밀키 이름 사용 감지',
    rx: /\bVITE_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_SECRET|ACCESS_TOKEN|SERVICE_ROLE)\s*[:=]\s*['"]?(?!\s*$)(?!your_|example|changeme|dummy|xxx)[A-Za-z0-9_./+-]{6,}/i,
    remediation: 'VITE_ 접두사가 붙은 변수는 브라우저 JS 번들에 그대로 포함됩니다. 비밀키는 서버 전용 환경변수로 분리하세요.',
  },
  {
    id: 'nginx-autoindex',
    severity: 'medium',
    category: '프레임워크 보안 설정 결함',
    title: 'Nginx 디렉토리 목록 노출(autoindex on;) 설정 감지',
    rx: /^\s*autoindex\s+on\s*;/im,
    remediation: '서버 파일 목록이 외부에 그대로 노출될 수 있습니다. 공개 파일 서버가 아니라면 autoindex off;로 변경하세요.',
  },
  {
    id: 'spring-actuator-wildcard',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'Spring Boot Actuator 전체 엔드포인트 공개(exposure.include=*) 감지',
    rx: /management\.endpoints\.web\.exposure\.include\s*[:=]\s*['"]?\*['"]?|exposure\s*:\s*[\r\n]+\s+include\s*:\s*['"]?\*['"]?/i,
    remediation: '/actuator/env, /heapdump 등 민감 엔드포인트가 노출될 수 있습니다. health,info 등 최소 항목만 허용하세요.',
  },
  {
    id: 'hardcoded-session-secret',
    severity: 'medium',
    category: '프레임워크 보안 설정 결함',
    title: 'Express/Flask 세션 시크릿 평문 하드코딩 감지',
    rx: /(?:app\.secret_key\s*=\s*['"](?!changeme|dev|test|example)[^'"]{6,}['"]|session\s*\(\s*\{[^}]{0,200}\bsecret\s*:\s*['"](?!changeme|dev|test|example)[^'"]{6,}['"])/i,
    remediation: '세션 서명 키가 코드에 노출되면 세션 위조가 가능합니다. process.env 또는 os.environ 환경변수에서 불러오세요.',
  },
  {
    id: 'vite-dev-server-exposed',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'Vite 개발 서버 외부 바인딩(host: 0.0.0.0 / true) 또는 fs.strict 비활성화 감지',
    rx: /(?:server\s*:\s*\{[\s\S]{0,260}\bhost\s*:\s*(?:true|['"]0\.0\.0\.0['"])|fs\s*:\s*\{[\s\S]{0,120}\bstrict\s*:\s*false\b|vite(?:\s+dev)?[^\n"'`]{0,60}--host(?:\s+0\.0\.0\.0)?\b)/i,
    remediation: 'Vite 개발 서버를 외부(0.0.0.0)에 노출하거나 fs.strict를 끄면 로컬 파일 유출·RCE 위험이 있습니다. 로컬 개발 시 127.0.0.1로 제한하고 운영은 vite build 결과만 배포하세요.',
  },
  {
    id: 'aspnet-hardcoded-machinekey',
    severity: 'high',
    category: '프레임워크 보안 설정 결함',
    title: 'ASP.NET web.config에 고정 machineKey(validationKey/decryptionKey) 하드코딩 감지',
    rx: /<machineKey\b[^>]{0,400}(?:validationKey|decryptionKey)\s*=\s*["'](?!AutoGenerate)[A-Fa-f0-9]{16,}["']/i,
    remediation: '공개·유출된 machineKey는 ViewState 역직렬화 RCE(NemesIIS 등)에 악용됩니다. 최신 .NET/IIS 보안 패치를 적용하고 machineKey를 즉시 재발급하세요.',
  },
];

/**
 * Pure static analyzer for a single file's content (easy to unit test).
 */
export function scanSourceContent(relPath, content) {
  const findings = [];
  const text = String(content || '');
  const lowerPath = relPath.toLowerCase();

  // 1. Check package.json lifecycle install hooks
  if (lowerPath === 'package.json' || lowerPath.endsWith('/package.json')) {
    try {
      const pkg = JSON.parse(text);
      const scripts = pkg.scripts || {};
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        if (typeof scripts[hook] === 'string' && scripts[hook].trim()) {
          const cmd = scripts[hook].trim();
          const isRisky = /(?:curl|wget|powershell|cmd|bash|sh |node -e|python|http:|https:)/i.test(cmd);
          findings.push({
            severity: isRisky ? 'high' : 'medium',
            category: '설치 시 자동 실행 스크립트',
            title: `package.json에 '${hook}' 자동 실행 훅이 포함되어 있습니다`,
            location: relPath,
            evidence: `${hook}: ${cmd.slice(0, 140)}`,
            remediation: 'npm install 시 자동 실행됩니다. 설치 전 해당 명령이 안전한지 확인하거나 `npm install --ignore-scripts`를 사용하세요.',
          });
        }
      }
    } catch {
      // ignore invalid JSON
    }
  }

  // 2. Check setup.py install-time command execution
  if (lowerPath === 'setup.py' || lowerPath.endsWith('/setup.py')) {
    if (/(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|urllib\.request\.urlopen)/i.test(text)) {
      findings.push({
        severity: 'high',
        category: '설치 시 자동 실행 스크립트',
        title: 'setup.py 내부에 시스템 명령 실행 또는 외부 네트워크 호출 코드가 있습니다',
        location: relPath,
        evidence: 'setup.py 내 os.system / subprocess / urlopen 감지',
        remediation: 'pip install 시 실행될 수 있으므로 setup.py 코드를 직접 확인한 뒤 설치하세요.',
      });
    }
  }

  // 2.5 Check Cloudflare Wrangler plain-text secrets inside `vars`
  if (/(?:^|\/)wrangler\.(?:toml|json|jsonc)$/.test(lowerPath)) {
    const varsSecretRx = /["']?[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|PASSWORD)["']?\s*[:=]\s*["'](?!\s*$)(?!your_|example|changeme|dummy|xxx)[^"']{8,}["']/i;
    const m = text.match(varsSecretRx);
    if (m && /(?:"vars"|\[vars\])/i.test(text)) {
      findings.push({
        severity: 'high',
        category: '프레임워크 보안 설정 결함',
        title: 'Cloudflare Wrangler 설정(vars)에 평문 시크릿·API 키 포함 의심',
        location: relPath,
        evidence: m[0].slice(0, 140),
        remediation: 'wrangler 설정 파일의 vars는 Git에 평문 노출됩니다. `wrangler secret put`으로 암호화 비밀값으로 등록하세요.',
      });
    }
  }

  // 3. Suspicious static code patterns (skip obvious doc/test files for lower noise)
  const isDocOrTest = /(?:^|\/)(?:readme|docs?|tests?|__tests__|spec|fixtures?)(?:\/|\.)/i.test(lowerPath);
  if (!isDocOrTest) {
    for (const pat of SUSPICIOUS_PATTERNS) {
      const m = text.match(pat.rx);
      if (m) {
        findings.push({
          severity: pat.severity,
          category: pat.category,
          title: pat.title,
          location: relPath,
          evidence: m[0].slice(0, 140),
          remediation: pat.remediation,
        });
      }
    }
  }

  return findings;
}

async function walkRepoFiles(rootDir) {
  const codeFiles = [];
  const executables = [];
  let totalFiles = 0;
  let skippedSymlinks = 0;

  async function walk(currentDir) {
    if (totalFiles >= MAX_FILES_TO_SCAN * 3) return;
    const entries = await fs.readdir(currentDir, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.venv') {
        continue;
      }
      if (entry.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      if (entry.isDirectory()) {
        await walk(fullPath);
      } else if (entry.isFile()) {
        totalFiles += 1;
        const ext = path.extname(entry.name).toLowerCase();
        if (EXECUTABLE_EXTENSIONS.has(ext)) {
          executables.push(relPath);
        }
        const isEnvFile = /^\.env(?:\.[^.]+)?$/i.test(entry.name) && !/\.(?:example|sample|template)$/i.test(entry.name);
        if ((CODE_EXTENSIONS.has(ext) || isEnvFile) && codeFiles.length < MAX_FILES_TO_SCAN && !entry.name.endsWith('.min.js')) {
          codeFiles.push({ fullPath, relPath });
        }
      }
    }
  }

  await walk(rootDir);
  return { codeFiles, executables, totalFiles, skippedSymlinks };
}

/**
 * Reusable safe static code scanner for any local directory (cloned repo or extracted ZIP).
 * Refuses symlinks and out-of-root path escapes via safeReadTextFile.
 */
export async function scanDirectoryStaticSecurity(rootDir, label = '') {
  const { codeFiles, executables, totalFiles, skippedSymlinks } = await walkRepoFiles(rootDir);
  const findings = [];

  for (const file of codeFiles) {
    const content = await safeReadTextFile(rootDir, file.fullPath, MAX_FILE_BYTES).catch(() => null);
    if (content === null) continue;
    for (const f of scanSourceContent(file.relPath, content)) {
      findings.push({
        ...f,
        source: f.source || 'builtin-static',
        location: label ? `${label} (${f.location})` : f.location,
        fingerprint: f.fingerprint || `static:${f.category}:${f.location}:${f.title}`,
      });
    }
  }

  if (skippedSymlinks > 0) {
    findings.push({
      source: 'builtin-static',
      severity: 'medium',
      category: '심볼릭 링크 안전 차단',
      title: `저장소 내 심볼릭 링크 ${skippedSymlinks}건의 읽기를 차단했습니다`,
      location: label || 'repository',
      evidence: `skippedSymlinks=${skippedSymlinks}`,
      remediation: '신뢰할 수 없는 저장소의 심볼릭 링크는 경로 탈출 공격에 악용될 수 있으므로 압축 해제·실행 전 대상을 확인하세요.',
      fingerprint: `static:symlink:${skippedSymlinks}`,
    });
  }

  return { findings, codeFiles, executables, totalFiles, skippedSymlinks };
}

async function runTrivyOnClonedDir(cloneDir, repoUrl) {
  const engines = await detectEngineStatus();
  const trivy = engines.engines.find((e) => e.id === 'trivy');
  if (!trivy || !trivy.installed) {
    return { status: 'skipped', message: 'Trivy 미설치', findings: [] };
  }
  try {
    const { stdout } = await execFileAsync(
      trivy.path || 'trivy',
      ['fs', '--scanners', 'vuln,secret', '--severity', 'HIGH,CRITICAL', '--format', 'json', '--quiet', cloneDir],
      { timeout: 120_000, maxBuffer: 8 * 1024 * 1024 }
    );
    const parsed = JSON.parse(stdout || '{}');
    const findings = [];
    for (const res of parsed.Results || []) {
      const target = res.Target || repoUrl;
      for (const v of res.Vulnerabilities || []) {
        findings.push({
          severity: String(v.Severity || 'high').toLowerCase(),
          category: '의존성 취약점 (Trivy CVE)',
          title: `${v.PkgName} (${v.InstalledVersion}): ${v.VulnerabilityID}`,
          location: target,
          evidence: v.Title || v.VulnerabilityID,
          remediation: v.FixedVersion
            ? `${v.PkgName}을(를) ${v.FixedVersion} 이상으로 업데이트 권장`
            : '최신 보안 패치 여부 확인 필요',
        });
      }
      for (const s of res.Secrets || []) {
        findings.push({
          severity: String(s.Severity || 'critical').toLowerCase(),
          category: '저장소 비밀키 노출 (Trivy)',
          title: `${s.Title || s.RuleID} 노출 의심`,
          location: `${target}:${s.StartLine || 1}`,
          evidence: s.RuleID || 'secret',
          remediation: '실제 유효한 키가 포함돼 있다면 즉시 폐기·교체가 필요합니다.',
        });
      }
    }
    return { status: 'completed', message: `Trivy 점검 완료 (${findings.length}건)`, findings };
  } catch (err) {
    return { status: 'error', message: (err?.message || 'Trivy 오류').slice(0, 180), findings: [] };
  }
}

export function computeGitHubVerdict(findings, executables) {
  let score = 100;
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };

  for (const f of findings) {
    const sev = f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium' ? f.severity : 'low';
    counts[sev] += 1;
    if (sev === 'critical') score -= 30;
    else if (sev === 'high') score -= 18;
    else if (sev === 'medium') score -= 8;
    else score -= 3;
  }

  if (executables.length > 0) {
    score -= Math.min(20, executables.length * 5);
  }
  score = Math.max(0, score);

  let verdict = '안전 (특이 위험 없음)';
  let verdictLevel = 'pass';
  if (counts.critical > 0 || score < 55) {
    verdict = '위험: 실행 전 코드 직접 확인 필수';
    verdictLevel = 'danger';
  } else if (counts.high > 0 || executables.length > 0 || score < 85) {
    verdict = '주의: 의심 항목 확인 후 사용 권장';
    verdictLevel = 'warn';
  }

  return { score, verdict, verdictLevel, counts };
}

/**
 * Clone a public GitHub/GitLab repo safely (hooks disabled, symlinks disabled, shallow)
 * and run static malware/script inspection + Trivy fs scan.
 */
export async function scanPublicGitHubRepo(rawRepoUrl) {
  const repoUrl = validateRepoUrl(rawRepoUrl);
  if (!repoUrl) {
    throw new Error('점검할 공개 GitHub 또는 GitLab 저장소 주소를 입력해 주세요.');
  }

  const startedAt = Date.now();
  const workDir = path.join(os.tmpdir(), `smb-sec-gh-${crypto.randomBytes(6).toString('hex')}`);
  const emptyHooksDir = path.join(workDir, 'empty-hooks');
  const cloneDir = path.join(workDir, 'repo');

  try {
    await fs.mkdir(emptyHooksDir, { recursive: true });

    // Safe shallow clone: hooks disabled, symlinks disabled, fsmonitor disabled, no terminal prompt
    await execFileAsync(
      'git',
      [
        'clone',
        '--depth',
        '1',
        '--single-branch',
        '-c',
        `core.hooksPath=${emptyHooksDir}`,
        '-c',
        'core.symlinks=false',
        '-c',
        'core.fsmonitor=false',
        repoUrl,
        cloneDir,
      ],
      {
        timeout: 60_000,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
      }
    );

    const { findings: staticFindings, codeFiles, executables, totalFiles } = await scanDirectoryStaticSecurity(cloneDir);

    if (executables.length > 0) {
      staticFindings.push({
        severity: 'medium',
        category: '바이너리·실행 파일 포함',
        title: `저장소 안에 실행 가능한 파일 ${executables.length}개가 포함되어 있습니다`,
        location: executables.slice(0, 5).join(', '),
        evidence: executables.slice(0, 8).join(', '),
        remediation: '소스코드 저장소에 .exe/.dll/.bat/.ps1 파일이 포함된 이유를 확인하고, 의심스러우면 VirusTotal로 추가 검사하세요.',
      });
    }

    const trivyRes = await runTrivyOnClonedDir(cloneDir, repoUrl);
    // Trivy가 미설치 또는 오류인 경우에도 내장 OSV 락파일 CVE 스캐너로 자동 폴백
    const osvRes =
      trivyRes.status === 'completed'
        ? { status: 'skipped_covered_by_trivy', message: 'Trivy 완료로 중복 생략', findings: [] }
        : await scanDirectoryLockfilesWithOsv(cloneDir);

    const depStatus = trivyRes.status === 'completed' ? trivyRes.status : osvRes.status;
    const depMessage =
      trivyRes.status === 'completed'
        ? trivyRes.message
        : `Trivy 미설치 → ${osvRes.message}`;

    const allFindings = [...staticFindings, ...trivyRes.findings, ...osvRes.findings];

    const sevRank = { critical: 3, high: 2, medium: 1, low: 0 };
    allFindings.sort((a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0));

    const summary = computeGitHubVerdict(allFindings, executables);

    return {
      repoUrl,
      checkedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      totalFiles,
      scannedCodeFiles: codeFiles.length,
      executablesCount: executables.length,
      executables: executables.slice(0, 20),
      trivyStatus: depStatus,
      trivyMessage: depMessage,
      osvStatus: osvRes.status,
      osvMessage: osvRes.message,
      score: summary.score,
      verdict: summary.verdict,
      verdictLevel: summary.verdictLevel,
      severityCounts: summary.counts,
      findings: allFindings,
    };
  } catch (err) {
    const msg = String(err?.stderr || err?.message || '');
    if (err?.code === 'ENOENT' || /not recognized|command not found|spawn git ENOENT/i.test(msg)) {
      throw new Error(
        '이 PC에 Git이 설치되어 있지 않아 GitHub 저장소를 불러올 수 없습니다. https://git-scm.com 에서 Git을 설치한 뒤 다시 시도해 주세요. (1단계 5초 검진과 2단계 ZIP 업로드는 Git 없이도 사용할 수 있습니다.)'
      );
    }
    if (/Repository not found|Authentication failed|could not read Username/i.test(msg)) {
      throw new Error('저장소를 찾을 수 없거나 비공개(Private) 저장소입니다. 공개 GitHub 주소인지 확인해 주세요.');
    }
    throw new Error(`저장소 점검 실패: ${msg.slice(0, 220)}`);
  } finally {
    await fs.rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}
