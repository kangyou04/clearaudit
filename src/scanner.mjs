/**
 * Non-Intrusive Website Security Health Check Engine v0.2 (Zero external dependencies)
 * Strictly passive & read-only:
 *  - Normal GET / (up to 128KB HTML body) + /robots.txt
 *  - Single TLS handshake + Public DNS TXT (SPF/DMARC)
 *  - Zero exploit payloads, zero brute-forcing, strict SSRF IP blocking
 */

import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

const REQUEST_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 131072; // 128KB passive HTML read cap
const MAX_ROBOTS_BYTES = 32768;

const MANAGED_SUBDOMAIN_SUFFIXES = [
  '.pages.dev',
  '.vercel.app',
  '.netlify.app',
  '.github.io',
  '.web.app',
  '.firebaseapp.com',
  '.hf.space',
  '.modal.run',
  '.imweb.me',
  '.cafe24.com',
  '.cafe24shop.com',
  '.modoo.at',
  '.creatorlink.net',
  '.sixshop.com',
  '.wixsite.com',
  '.tistory.com',
];

export function isManagedSubdomain(hostname) {
  const lower = String(hostname || '').toLowerCase();
  return MANAGED_SUBDOMAIN_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

export function parseTargetUrl(rawInput) {
  const raw = String(rawInput || '').trim();
  if (!raw) {
    throw new Error('점검할 홈페이지 주소(도메인 또는 페이지 경로)를 입력해 주세요.');
  }

  let candidate = raw;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('올바른 홈페이지 주소 형식이 아닙니다. 예: example.co.kr 또는 example.co.kr/login');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || !hostname.includes('.') || hostname.length > 253) {
    throw new Error('유효한 도메인 주소를 입력해 주세요. 예: myshop.co.kr');
  }
  if (/[^a-z0-9.-]/.test(hostname)) {
    throw new Error('도메인에 허용되지 않는 문자가 포함되어 있습니다.');
  }
  if (net.isIP(hostname)) {
    throw new Error('IP 주소 대신 도메인 이름(예: myshop.co.kr)을 입력해 주세요.');
  }

  const pathname = parsed.pathname || '/';
  const search = parsed.search || '';
  const targetPath = `${pathname}${search}`;
  if (raw.includes('..') || targetPath.length > 512 || targetPath.includes('..') || /[\r\n\0]/.test(targetPath)) {
    throw new Error('허용되지 않는 경로 형식입니다.');
  }

  return {
    hostname,
    targetPath,
    displayTarget: targetPath === '/' ? hostname : `${hostname}${targetPath}`,
  };
}

export function normalizeDomain(rawInput) {
  return parseTargetUrl(rawInput).hostname;
}

export function isPrivateOrReservedIp(ip) {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

async function resolvePublicIp(hostname) {
  let records;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error(`도메인(${hostname})을 찾을 수 없습니다. 주소 오타 여부를 확인해 주세요.`);
  }
  if (!records || records.length === 0) {
    throw new Error(`도메인(${hostname})에 연결된 IP 주소가 없습니다.`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('내부망 또는 로컬 주소는 보안상 점검할 수 없습니다.');
    }
  }
  return records[0].address;
}

function fetchSingleRequest(targetUrl, { maxBytes = MAX_HTML_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        timeout: REQUEST_TIMEOUT_MS,
        headers: {
          'User-Agent': 'ClearAudit/1.0 (Non-Intrusive Health Check)',
          Accept: 'text/html,text/plain;q=0.9,*/*;q=0.8',
          'Accept-Encoding': 'identity',
        },
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        let bytesRead = 0;
        let settled = false;

        function finish() {
          if (settled) return;
          settled = true;
          const buf = Buffer.concat(chunks);
          resolve({
            url: targetUrl,
            statusCode: res.statusCode || 0,
            headers: res.headers,
            bodyText: buf.toString('utf-8'),
          });
        }

        res.on('data', (chunk) => {
          if (bytesRead < maxBytes) {
            const slice = bytesRead + chunk.length > maxBytes ? chunk.subarray(0, maxBytes - bytesRead) : chunk;
            chunks.push(slice);
            bytesRead += slice.length;
          }
          if (bytesRead >= maxBytes) {
            res.destroy();
            finish();
          }
        });
        res.on('end', finish);
        res.on('close', finish);
      }
    );

    req.on('timeout', () => req.destroy(new Error('서버 응답 시간이 초과되었습니다(8초).')));
    req.on('error', (err) => reject(err));
    req.end();
  });
}

async function fetchWithRedirects(startUrl, options = {}) {
  let currentUrl = startUrl;
  const hops = [];

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const parsed = new URL(currentUrl);
    await resolvePublicIp(parsed.hostname);
    const res = await fetchSingleRequest(currentUrl, options);
    hops.push({ url: currentUrl, statusCode: res.statusCode, location: res.headers.location || null });

    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      currentUrl = new URL(res.headers.location, currentUrl).toString();
      continue;
    }
    return {
      finalUrl: currentUrl,
      statusCode: res.statusCode,
      headers: res.headers,
      bodyText: res.bodyText || '',
      hops,
    };
  }

  return {
    finalUrl: currentUrl,
    statusCode: hops[hops.length - 1]?.statusCode || 0,
    headers: {},
    bodyText: '',
    hops,
  };
}

function inspectTlsCertificate(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: REQUEST_TIMEOUT_MS,
      },
      () => {
        try {
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          const protocol = socket.getProtocol() || 'unknown';
          const cert = socket.getPeerCertificate(false);
          socket.end();

          if (!cert || !cert.valid_to) {
            resolve({ available: false, error: 'SSL 인증서 정보를 읽을 수 없습니다.' });
            return;
          }

          const validToDate = new Date(cert.valid_to);
          const daysRemaining = Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
          const issuer = cert.issuer?.O || cert.issuer?.CN || '알 수 없음';

          resolve({
            available: true,
            authorized,
            authError,
            protocol,
            issuer,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
          });
        } catch (err) {
          socket.destroy();
          resolve({ available: false, error: err?.message || 'TLS 점검 실패' });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ available: false, error: 'HTTPS(443) 연결 시간이 초과되었습니다.' });
    });
    socket.on('error', (err) => {
      resolve({ available: false, error: err?.message || 'HTTPS(443) 연결에 실패했습니다.' });
    });
  });
}

async function inspectDnsEmailSecurity(hostname) {
  const parts = hostname.split('.');
  const rootCandidates = [hostname];
  if (parts.length > 2 && parts[0] === 'www') {
    rootCandidates.push(parts.slice(1).join('.'));
  }

  let spfRecord = null;
  let dmarcRecord = null;
  let checkedDomain = hostname;

  for (const domain of rootCandidates) {
    try {
      const txtRecords = await dns.resolveTxt(domain);
      const flat = txtRecords.map((chunks) => chunks.join(''));
      const foundSpf = flat.find((r) => /^v=spf1\b/i.test(r.trim()));
      if (foundSpf) {
        spfRecord = foundSpf.trim();
        checkedDomain = domain;
        break;
      }
    } catch {
      // Ignore NXDOMAIN/NODATA
    }
  }

  for (const domain of [checkedDomain, ...rootCandidates]) {
    try {
      const dmarcRecords = await dns.resolveTxt(`_dmarc.${domain}`);
      const flat = dmarcRecords.map((chunks) => chunks.join(''));
      const foundDmarc = flat.find((r) => /^v=DMARC1\b/i.test(r.trim()));
      if (foundDmarc) {
        dmarcRecord = foundDmarc.trim();
        break;
      }
    } catch {
      // Ignore NXDOMAIN/NODATA
    }
  }

  let dmarcPolicy = null;
  if (dmarcRecord) {
    const m = dmarcRecord.match(/\bp=([a-z]+)/i);
    dmarcPolicy = m ? m[1].toLowerCase() : null;
  }

  return { checkedDomain, spfRecord, dmarcRecord, dmarcPolicy };
}

/**
 * Detect hosting/CMS platform passively from headers, hostname, and HTML.
 */
export function detectPlatform({ hostname = '', headers = {}, html = '' }) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = String(v || '');
  }
  const server = (h['server'] || '').toLowerCase();
  const lowerHost = String(hostname).toLowerCase();
  const lowerHtml = String(html || '').toLowerCase();

  const tags = [];
  if (lowerHost.endsWith('.pages.dev')) tags.push('Cloudflare Pages');
  else if (server.includes('cloudflare') || h['cf-ray']) tags.push('Cloudflare');

  if (lowerHost.endsWith('.vercel.app') || h['x-vercel-id']) tags.push('Vercel');
  if (lowerHost.endsWith('.netlify.app') || h['x-nf-request-id']) tags.push('Netlify');
  if (lowerHost.endsWith('.cafe24.com') || lowerHtml.includes('cafe24.com') || lowerHtml.includes('ec-data-')) {
    tags.push('카페24(Cafe24)');
  }
  if (lowerHost.endsWith('.imweb.me') || lowerHtml.includes('imweb.me') || lowerHtml.includes('cdn.imweb.me')) {
    tags.push('아임웹(Imweb)');
  }
  if (lowerHtml.includes('/wp-content/') || lowerHtml.includes('wp-includes') || /<meta[^>]+name=["']generator["'][^>]+wordpress/i.test(html)) {
    tags.push('워드프레스(WordPress)');
  }
  if (lowerHtml.includes('g5_url') || lowerHtml.includes('gnuboard') || lowerHtml.includes('bbs/board.php')) {
    tags.push('그누보드(Gnuboard)');
  }
  if (tags.length === 0) {
    if (server.includes('nginx')) tags.push('Nginx');
    else if (server.includes('apache')) tags.push('Apache');
    else if (server.includes('iis')) tags.push('IIS');
  }

  return tags.length > 0 ? tags : ['일반 웹서버'];
}

/**
 * Passive HTML body analyzer: mixed content, insecure forms, exposed secrets, outdated jQuery/generator.
 */
export function analyzeHtmlPassive(html = '') {
  const text = String(html || '');

  // Mixed content (http:// resources loaded inside an HTTPS page)
  const mixedScripts = [];
  const scriptRx = /<(?:script|iframe)[^>]+src=["'](http:\/\/[^"']+)["']/gi;
  let m;
  while ((m = scriptRx.exec(text)) !== null && mixedScripts.length < 5) {
    if (!/localhost|127\.0\.0\.1/.test(m[1])) mixedScripts.push(m[1]);
  }

  const mixedMedia = [];
  const mediaRx = /<(?:img|link)[^>]+(?:src|href)=["'](http:\/\/[^"']+)["']/gi;
  while ((m = mediaRx.exec(text)) !== null && mixedMedia.length < 5) {
    if (!/localhost|127\.0\.0\.1|w3\.org|xmlns|schema\.org/.test(m[1])) mixedMedia.push(m[1]);
  }

  // Non-HTTPS form actions
  const insecureForms = [];
  const formRx = /<form[^>]+action=["'](http:\/\/[^"']+)["']/gi;
  while ((m = formRx.exec(text)) !== null && insecureForms.length < 5) {
    insecureForms.push(m[1]);
  }

  // High-confidence exposed secret keys in client HTML
  const secretPatterns = [
    { name: 'OpenAI 키', rx: /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{24,}\b/g },
    { name: 'AWS 액세스 키', rx: /\bAKIA[0-9A-Z]{16}\b/g },
    { name: 'GitHub 토큰', rx: /\bgh[pousr]_[A-Za-z0-9_]{24,}\b/g },
    { name: 'Slack 토큰', rx: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g },
    { name: 'Toss 시크릿 키', rx: /\blive_sk_[A-Za-z0-9_]{16,}\b/g },
    { name: '개인키(Private Key)', rx: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  ];
  const exposedSecrets = [];
  for (const pat of secretPatterns) {
    if (pat.rx.test(text)) {
      exposedSecrets.push(pat.name);
    }
  }

  // Outdated jQuery & CMS generator exposure
  const outdatedLibs = [];
  const jqMatch = text.match(/jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i);
  if (jqMatch) {
    const ver = jqMatch[1];
    const [major, minor] = ver.split('.').map(Number);
    if (major < 3 || (major === 3 && minor < 5)) {
      outdatedLibs.push(`jQuery ${ver} (구버전 XSS 취약점 존재)`);
    }
  }

  const genMatch = text.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  const generator = genMatch ? genMatch[1].trim() : null;

  // Exposed Vite dev server in production (/@vite/client)
  const exposedDevServer = /<script[^>]+src=["'][^"']*\/@vite\/client["']/i.test(text)
    ? 'Vite 개발 서버 (/@vite/client)'
    : null;

  return {
    mixedScripts,
    mixedMedia,
    insecureForms,
    exposedSecrets,
    outdatedLibs,
    generator,
    exposedDevServer,
  };
}

/**
 * Inspect standard /robots.txt for accidentally advertised sensitive internal paths.
 */
export function analyzeRobotsTxt(robotsText = '') {
  const sensitivePatterns = [
    /^\/admin\b/i,
    /^\/adm\b/i,
    /^\/administrator\b/i,
    /^\/backup/i,
    /^\/db\b/i,
    /^\/sql/i,
    /^\/phpmyadmin/i,
    /^\/config/i,
    /^\/private/i,
    /^\/secret/i,
    /^\/internal/i,
    /^\/\.env/i,
    /^\/\.git/i,
  ];

  const exposedPaths = [];
  const lines = String(robotsText || '').split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*Disallow:\s*(\S+)/i);
    if (!m) continue;
    const p = m[1].trim();
    if (sensitivePatterns.some((rx) => rx.test(p)) && !exposedPaths.includes(p)) {
      exposedPaths.push(p);
    }
  }
  return { exposedPaths };
}

function getPlatformHeaderHint(platforms) {
  if (platforms.includes('Cloudflare Pages')) {
    return 'Cloudflare Pages 프로젝트의 public/_headers 파일에 `Strict-Transport-Security: max-age=31536000; includeSubDomains` 등 누락 헤더를 1줄 추가 후 재배포해 주세요.';
  }
  if (platforms.includes('Cloudflare')) {
    return 'Cloudflare 대시보드 [SSL/TLS -> Edge Certificates -> HSTS 활성화] 및 [Rules -> Transform Rules]에서 보안 헤더를 바로 추가할 수 있습니다.';
  }
  if (platforms.includes('카페24(Cafe24)')) {
    return '카페24 관리자 또는 고객센터에 보안서버(SSL) 강제 적용 및 보안 헤더 설정 가능 여부를 문의해 주세요.';
  }
  if (platforms.includes('아임웹(Imweb)')) {
    return '아임웹 관리자 [환경설정 -> SSL 보안서버]에서 HTTPS 강제 리다이렉트를 켜고, 추가 보안 헤더는 아임웹 고객센터에 문의해 주세요.';
  }
  if (platforms.includes('워드프레스(WordPress)')) {
    return '워드프레스 보안 플러그인(예: Headers Security Advanced & HSTS WP) 또는 웹서버(.htaccess/Nginx) 설정으로 보안 헤더를 추가해 주세요.';
  }
  return '웹서버(Nginx/Apache) 또는 CDN 설정에 누락된 보안 헤더 추가를 요청해 주세요.';
}

/**
 * Pure evaluator function (deterministic, unit-testable without network).
 */
export function evaluateFindings({
  hostname,
  httpRedirect,
  tlsInfo,
  headers = {},
  dnsEmail,
  html = '',
  robotsTxt = '',
}) {
  const checks = [];
  let score = 100;

  const h = {};
  for (const [k, v] of Object.entries(headers || {})) {
    h[k.toLowerCase()] = v;
  }

  const platforms = detectPlatform({ hostname, headers: h, html });

  // 1. SSL / HTTPS Certificate
  if (!tlsInfo || !tlsInfo.available) {
    score -= 30;
    checks.push({
      id: 'tls',
      category: 'HTTPS · SSL 인증서',
      status: 'danger',
      statusLabel: '위험',
      summary: 'HTTPS 보안 연결이 활성화되지 않았거나 인증서를 확인할 수 없습니다.',
      detail: tlsInfo?.error || '브라우저 주소창에 "주의 요함" 경고가 표시될 수 있습니다.',
      fixGuide: '호스팅사(가비아·카페24·아임웹 등) 관리자에서 무료 SSL(Let’s Encrypt) 또는 보안서버 인증서를 설치해 주세요.',
    });
  } else if (!tlsInfo.authorized || tlsInfo.daysRemaining < 0) {
    score -= 25;
    checks.push({
      id: 'tls',
      category: 'HTTPS · SSL 인증서',
      status: 'danger',
      statusLabel: '위험',
      summary: tlsInfo.daysRemaining < 0
        ? `SSL 인증서가 만료되었습니다(${Math.abs(tlsInfo.daysRemaining)}일 경과).`
        : 'SSL 인증서 신뢰성 검증에 실패했습니다.',
      detail: `발급기관: ${tlsInfo.issuer} · 프로토콜: ${tlsInfo.protocol}${tlsInfo.authError ? ` · 사유: ${tlsInfo.authError}` : ''}`,
      fixGuide: '만료되거나 도메인이 불일치하는 SSL 인증서를 즉시 갱신해 주세요.',
    });
  } else if (tlsInfo.daysRemaining <= 14) {
    score -= 10;
    checks.push({
      id: 'tls',
      category: 'HTTPS · SSL 인증서',
      status: 'warn',
      statusLabel: '주의',
      summary: `SSL 인증서 만료가 ${tlsInfo.daysRemaining}일 남았습니다.`,
      detail: `발급기관: ${tlsInfo.issuer} · 프로토콜: ${tlsInfo.protocol}`,
      fixGuide: '만료 전 자동 갱신이 켜져 있는지 호스팅사에서 미리 확인해 주세요.',
    });
  } else {
    const oldTls = tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1';
    if (oldTls) {
      score -= 10;
      checks.push({
        id: 'tls',
        category: 'HTTPS · SSL 인증서',
        status: 'warn',
        statusLabel: '주의',
        summary: `인증서는 유효(잔여 ${tlsInfo.daysRemaining}일)하지만 구형 암호화(${tlsInfo.protocol})를 사용 중입니다.`,
        detail: `발급기관: ${tlsInfo.issuer}`,
        fixGuide: '웹서버 설정에서 TLS 1.2 이상(권장 TLS 1.3)만 허용하도록 변경해 주세요.',
      });
    } else {
      checks.push({
        id: 'tls',
        category: 'HTTPS · SSL 인증서',
        status: 'pass',
        statusLabel: '안전',
        summary: `SSL 인증서가 정상이며 ${tlsInfo.daysRemaining}일 남았습니다.`,
        detail: `발급기관: ${tlsInfo.issuer} · 프로토콜: ${tlsInfo.protocol}`,
        fixGuide: '',
      });
    }
  }

  // 2. HTTP -> HTTPS automatic redirect
  if (httpRedirect?.redirectsToHttps) {
    checks.push({
      id: 'https-redirect',
      category: 'HTTPS 자동 전환',
      status: 'pass',
      statusLabel: '안전',
      summary: '일반(http://) 주소로 접속해도 자동으로 보안(https://) 연결로 전환됩니다.',
      detail: `최종 연결 주소: ${httpRedirect.finalUrl}`,
      fixGuide: '',
    });
  } else {
    score -= 10;
    checks.push({
      id: 'https-redirect',
      category: 'HTTPS 자동 전환',
      status: 'warn',
      statusLabel: '주의',
      summary: 'http:// 접속 시 https://로 자동 전환되지 않습니다.',
      detail: httpRedirect?.error || `현재 응답 주소: ${httpRedirect?.finalUrl || '확인 불가'}`,
      fixGuide: '웹서버 또는 호스팅 설정에서 "모든 HTTP 접속을 HTTPS로 강제 리다이렉트(301)" 옵션을 켜주세요.',
    });
  }

  // 3. Core Security Headers (Mozilla HTTP Observatory-aligned quality checks)
  const hstsVal = String(h['strict-transport-security'] || '');
  const hstsMaxAgeMatch = hstsVal.match(/max-age=(\d+)/i);
  const hstsMaxAge = hstsMaxAgeMatch ? Number(hstsMaxAgeMatch[1]) : 0;
  const hasStrongHsts = Boolean(hstsVal) && hstsMaxAge >= 15552000; // >= 180 days

  const cspVal = String(h['content-security-policy'] || '');
  const hasCsp = Boolean(cspVal);
  const cspWeak = hasCsp && /'unsafe-eval'|script-src[^;]*\*/i.test(cspVal);

  const hasFrame =
    Boolean(h['x-frame-options']) ||
    (hasCsp && /frame-ancestors/i.test(cspVal));
  const hasNoSniff = String(h['x-content-type-options'] || '').toLowerCase().includes('nosniff');

  const headerIssues = [];
  if (!hstsVal) headerIssues.push('HSTS(HTTPS 강제) 누락');
  else if (!hasStrongHsts) headerIssues.push(`HSTS 유효기간 짧음(${hstsMaxAge}초, 권장 6개월 이상)`);
  if (!hasFrame) headerIssues.push('X-Frame-Options(클릭재킹 방지) 누락');
  if (!hasNoSniff) headerIssues.push('X-Content-Type-Options(파일 위조 방지) 누락');
  if (!hasCsp) headerIssues.push('CSP(악성 스크립트 차단) 누락');
  else if (cspWeak) headerIssues.push('CSP에 unsafe-eval 또는 와일드카드(*) 허용');

  if (headerIssues.length === 0) {
    checks.push({
      id: 'headers',
      category: '웹 기본 방어 헤더',
      status: 'pass',
      statusLabel: '안전',
      summary: '핵심 보안 헤더 4종(HSTS, CSP, X-Frame-Options, nosniff)이 강하게 적용되어 있습니다.',
      detail: `감지된 환경: ${platforms.join(', ')}`,
      fixGuide: '',
    });
  } else if (headerIssues.length <= 2) {
    score -= 6;
    checks.push({
      id: 'headers',
      category: '웹 기본 방어 헤더',
      status: 'info',
      statusLabel: '권장',
      summary: `일부 보안 헤더 보완이 필요합니다: ${headerIssues.join(', ')}`,
      detail: `감지된 환경: ${platforms.join(', ')}`,
      fixGuide: getPlatformHeaderHint(platforms),
    });
  } else {
    score -= 14;
    checks.push({
      id: 'headers',
      category: '웹 기본 방어 헤더',
      status: 'warn',
      statusLabel: '주의',
      summary: `주요 보안 헤더 ${headerIssues.length}개 항목이 누락 또는 약하게 설정되어 있습니다.`,
      detail: headerIssues.join(' / '),
      fixGuide: getPlatformHeaderHint(platforms),
    });
  }

  // 4. Cookie & CORS Security
  const rawCookies = h['set-cookie'];
  const cookieList = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const insecureCookies = cookieList.filter((c) => {
    const lower = c.toLowerCase();
    return !lower.includes('secure') || !lower.includes('httponly');
  });
  const acao = String(h['access-control-allow-origin'] || '').trim();
  const acac = String(h['access-control-allow-credentials'] || '').trim().toLowerCase();
  const dangerousCors = acao === '*' && acac === 'true';

  if (dangerousCors) {
    score -= 15;
    checks.push({
      id: 'cookies-cors',
      category: '쿠키 및 CORS 접근 제어',
      status: 'danger',
      statusLabel: '위험',
      summary: 'CORS가 모든 외부 사이트(*)의 인증 요청(Credentials)을 허용하도록 오설정되어 있습니다.',
      detail: '외부 악성 사이트에서 로그인된 사용자의 데이터를 가로챌 위험이 있습니다.',
      fixGuide: 'Access-Control-Allow-Origin을 `*` 대신 허용된 본인 도메인으로 제한해 주세요.',
    });
  } else if (insecureCookies.length > 0) {
    score -= 8;
    checks.push({
      id: 'cookies-cors',
      category: '쿠키 및 CORS 접근 제어',
      status: 'warn',
      statusLabel: '주의',
      summary: `쿠키 ${cookieList.length}개 중 ${insecureCookies.length}개에 Secure 또는 HttpOnly 속성이 빠져 있습니다.`,
      detail: '세션 쿠키에 이 속성이 없으면 악성 스크립트(XSS)로 로그인 정보가 탈취될 수 있습니다.',
      fixGuide: '개발사/호스팅사에 쿠키 발급 시 Secure, HttpOnly, SameSite=Lax 옵션을 활성화해 달라고 요청해 주세요.',
    });
  } else {
    checks.push({
      id: 'cookies-cors',
      category: '쿠키 및 CORS 접근 제어',
      status: 'pass',
      statusLabel: '안전',
      summary: cookieList.length > 0
        ? `발급된 쿠키 ${cookieList.length}개에 보호 속성이 적용되었고 위험한 CORS 설정이 없습니다.`
        : '첫 화면에서 노출된 취약 쿠키나 위험한 CORS 설정이 없습니다.',
      detail: '로그인 이후 쿠키는 2단계 정밀 점검에서 추가 확인할 수 있습니다.',
      fixGuide: '',
    });
  }

  // 5. Email Spoofing Protection (SPF & DMARC)
  const hasSpf = Boolean(dnsEmail?.spfRecord);
  const hasDmarc = Boolean(dnsEmail?.dmarcRecord);
  const managedSubdomain = isManagedSubdomain(hostname);

  if (hasSpf && hasDmarc && dnsEmail.dmarcPolicy !== 'none') {
    checks.push({
      id: 'email-auth',
      category: '이메일 사칭 방지 (SPF·DMARC)',
      status: 'pass',
      statusLabel: '안전',
      summary: `SPF와 DMARC(정책: ${dnsEmail.dmarcPolicy})가 모두 설정되어 있습니다.`,
      detail: '타인이 내 가게 도메인을 사칭해 스팸·피싱 메일을 보내는 것을 막아줍니다.',
      fixGuide: '',
    });
  } else if (!hasSpf && !hasDmarc && managedSubdomain) {
    checks.push({
      id: 'email-auth',
      category: '이메일 사칭 방지 (SPF·DMARC)',
      status: 'info',
      statusLabel: '참고',
      summary: '호스팅 기본 서브도메인을 사용 중이라 이메일 DNS 감점에서 제외했습니다.',
      detail: '기본 제공 주소(*.pages.dev, *.imweb.me, *.cafe24.com 등)는 DNS 직접 수정 대상이 아닙니다. 추후 자체 도메인을 연결할 때 SPF·DMARC를 설정해 주세요.',
      fixGuide: '',
    });
  } else if (hasSpf || hasDmarc) {
    score -= 6;
    const missing = !hasSpf ? 'SPF' : !hasDmarc ? 'DMARC' : 'DMARC 강제 정책(quarantine/reject)';
    checks.push({
      id: 'email-auth',
      category: '이메일 사칭 방지 (SPF·DMARC)',
      status: 'info',
      statusLabel: '권장',
      summary: `일부 이메일 보안 설정(${missing}) 보완을 권장합니다.`,
      detail: `SPF: ${hasSpf ? '설정됨' : '없음'} · DMARC: ${hasDmarc ? `설정됨(${dnsEmail.dmarcPolicy || '확인'})` : '없음'}`,
      fixGuide: `도메인 관리(가비아·후이즈·Cloudflare 등) DNS TXT 레코드에 ${missing} 설정을 추가해 주세요.`,
    });
  } else {
    score -= 12;
    checks.push({
      id: 'email-auth',
      category: '이메일 사칭 방지 (SPF·DMARC)',
      status: 'warn',
      statusLabel: '주의',
      summary: 'SPF와 DMARC 설정이 모두 없습니다.',
      detail: '공격자가 내 도메인(@가게도메인)으로 고객에게 사칭 피싱 메일을 보낼 수 있는 상태입니다.',
      fixGuide: '도메인 관리처 DNS에 메일 발송 서버를 제한하는 SPF(v=spf1 ...) 및 DMARC(v=DMARC1; p=quarantine;) TXT 레코드를 등록해 주세요.',
    });
  }

  // 6. Server Version Information Disclosure
  const serverVal = String(h['server'] || '');
  const poweredByVal = String(h['x-powered-by'] || '');
  const versionLeak = /\/\d+\.\d+/.test(serverVal) || /\d+\.\d+/.test(poweredByVal);
  if (versionLeak) {
    score -= 6;
    checks.push({
      id: 'server-leak',
      category: '서버·프로그램 버전 노출',
      status: 'info',
      statusLabel: '권장',
      summary: '응답 헤더에 웹서버 또는 PHP/프레임워크 상세 버전이 그대로 노출되고 있습니다.',
      detail: `노출 값: ${[serverVal && `Server: ${serverVal}`, poweredByVal && `X-Powered-By: ${poweredByVal}`].filter(Boolean).join(' / ')}`,
      fixGuide: 'Nginx(server_tokens off), Apache(ServerTokens Prod), PHP(expose_php = Off) 설정으로 상세 버전 노출을 꺼주세요.',
    });
  } else {
    checks.push({
      id: 'server-leak',
      category: '서버·프로그램 버전 노출',
      status: 'pass',
      statusLabel: '안전',
      summary: '상세 서버/언어 버전 번호가 외부에 노출되지 않았습니다.',
      detail: serverVal ? `Server 헤더: ${serverVal}` : '불필요한 버전 헤더 없음',
      fixGuide: '',
    });
  }

  // 7. Passive HTML Analysis: Mixed Content & Insecure Forms
  const htmlAnalysis = analyzeHtmlPassive(html);
  if (htmlAnalysis.insecureForms.length > 0 || htmlAnalysis.mixedScripts.length > 0) {
    score -= 12;
    const issues = [];
    if (htmlAnalysis.insecureForms.length > 0) issues.push(`비암호화(http://) 입력 폼 ${htmlAnalysis.insecureForms.length}건`);
    if (htmlAnalysis.mixedScripts.length > 0) issues.push(`비암호화 외부 스크립트/프레임 ${htmlAnalysis.mixedScripts.length}건`);
    checks.push({
      id: 'mixed-content',
      category: '페이지 내 비암호화 요소 (혼합 콘텐츠)',
      status: 'warn',
      statusLabel: '주의',
      summary: `HTTPS 페이지 안에 암호화되지 않은 요소가 섞여 있습니다: ${issues.join(', ')}`,
      detail: `예시: ${(htmlAnalysis.insecureForms[0] || htmlAnalysis.mixedScripts[0])}`,
      fixGuide: 'HTML 코드 내 `http://`로 된 폼 전송 주소와 스크립트 주소를 모두 `https://`로 변경해 주세요.',
    });
  } else if (htmlAnalysis.mixedMedia.length > 0) {
    score -= 4;
    checks.push({
      id: 'mixed-content',
      category: '페이지 내 비암호화 요소 (혼합 콘텐츠)',
      status: 'info',
      statusLabel: '권장',
      summary: `http:// 이미지 또는 스타일 링크가 ${htmlAnalysis.mixedMedia.length}건 감지되었습니다.`,
      detail: `예시: ${htmlAnalysis.mixedMedia[0]}`,
      fixGuide: '브라우저 보안 경고를 막기 위해 이미지·CSS 주소를 `https://`로 통일해 주세요.',
    });
  } else {
    checks.push({
      id: 'mixed-content',
      category: '페이지 내 비암호화 요소 (혼합 콘텐츠)',
      status: 'pass',
      statusLabel: '안전',
      summary: '첫 화면 HTML에서 비암호화(http://) 폼이나 혼합 콘텐츠가 발견되지 않았습니다.',
      detail: 'HTTPS 암호화 연결이 페이지 내부 리소스까지 깔끔하게 유지되고 있습니다.',
      fixGuide: '',
    });
  }

  // 8. Passive HTML Client Secret / API Key Exposure
  if (htmlAnalysis.exposedSecrets.length > 0) {
    score -= 25;
    checks.push({
      id: 'client-secrets',
      category: '웹페이지 소스 내 API 키·비밀키 노출',
      status: 'danger',
      statusLabel: '위험',
      summary: `공개 HTML 소스에서 민감 키 패턴이 감지되었습니다: ${htmlAnalysis.exposedSecrets.join(', ')}`,
      detail: '브라우저 소스 보기로 누구나 키를 복사해 무단 과금이나 데이터 탈취에 악용할 수 있습니다.',
      fixGuide: '노출된 API 키를 즉시 폐기·재발급하고, 프론트엔드 HTML이 아닌 서버 환경변수로 옮겨 주세요.',
    });
  } else {
    checks.push({
      id: 'client-secrets',
      category: '웹페이지 소스 내 API 키·비밀키 노출',
      status: 'pass',
      statusLabel: '안전',
      summary: '첫 화면 HTML 소스에서 하드코딩된 주요 API 키나 비밀키가 발견되지 않았습니다.',
      detail: 'OpenAI, AWS, GitHub, Slack, Toss 시크릿, 개인키 패턴 기준',
      fixGuide: '',
    });
  }

  // 9. Outdated Client Library, Exposed Dev Server & CMS Generator Disclosure
  if (htmlAnalysis.exposedDevServer) {
    score -= 15;
    checks.push({
      id: 'outdated-libs',
      category: '구버전 라이브러리 · 개발 서버 노출',
      status: 'fail',
      statusLabel: '위험',
      summary: `운영 주소에 ${htmlAnalysis.exposedDevServer}가 외부 노출되어 있습니다!`,
      detail: 'Vite 개발 서버가 외부에 노출되면 최근 공개된 인코딩 우회 취약점 등을 통해 서버 내부 파일 유출·RCE 위험이 있습니다.',
      fixGuide: '개발 서버(vite dev) 외부 노출을 즉시 중단하고, `vite build`로 생성한 정적 프로덕션 빌드만 배포해 주세요.',
    });
  } else if (htmlAnalysis.outdatedLibs.length > 0) {
    score -= 8;
    checks.push({
      id: 'outdated-libs',
      category: '구버전 라이브러리 · CMS 정보',
      status: 'warn',
      statusLabel: '주의',
      summary: `알려진 취약점이 있는 구버전 스크립트가 감지되었습니다: ${htmlAnalysis.outdatedLibs.join(', ')}`,
      detail: htmlAnalysis.generator ? `감지된 CMS 표기: ${htmlAnalysis.generator}` : `감지된 플랫폼: ${platforms.join(', ')}`,
      fixGuide: '사용 중인 jQuery를 3.5 이상 최신 버전으로 업데이트하고, CMS 및 플러그인 보안 패치를 적용해 주세요.',
    });
  } else if (htmlAnalysis.generator && /\d+\.\d+/.test(htmlAnalysis.generator)) {
    score -= 4;
    checks.push({
      id: 'outdated-libs',
      category: '구버전 라이브러리 · CMS 정보',
      status: 'info',
      statusLabel: '권장',
      summary: `HTML 메타태그에 CMS 상세 버전(${htmlAnalysis.generator})이 노출되어 있습니다.`,
      detail: `감지된 플랫폼: ${platforms.join(', ')}`,
      fixGuide: '자동화 해킹 봇이 버전을 특정하지 못하도록 CMS generator 메타태그 숨김 처리를 권장합니다.',
    });
  } else {
    checks.push({
      id: 'outdated-libs',
      category: '구버전 라이브러리 · CMS 정보',
      status: 'pass',
      statusLabel: '안전',
      summary: '구버전 jQuery나 취약한 CMS 버전 표기가 노출되지 않았습니다.',
      detail: `감지된 플랫폼: ${platforms.join(', ')}`,
      fixGuide: '',
    });
  }

  // 10. robots.txt Sensitive Path Disclosure
  const robotsAnalysis = analyzeRobotsTxt(robotsTxt);
  if (robotsAnalysis.exposedPaths.length > 0) {
    score -= 6;
    checks.push({
      id: 'robots-txt',
      category: 'robots.txt 내부 경로 노출',
      status: 'info',
      statusLabel: '권장',
      summary: `robots.txt에 관리자·백업 등 민감해 보이는 경로가 적혀 있습니다: ${robotsAnalysis.exposedPaths.slice(0, 4).join(', ')}`,
      detail: 'robots.txt는 누구나 볼 수 있는 공개 파일이라 공격자가 관리자 주소를 찾는 첫 번째 참고 자료로 씁니다.',
      fixGuide: '관리자/백업 경로는 robots.txt로 숨기지 말고 IP 접근 제한·로그인 인증으로 보호하며, 불필요한 민감 경로 표기는 정리해 주세요.',
    });
  } else {
    checks.push({
      id: 'robots-txt',
      category: 'robots.txt 내부 경로 노출',
      status: 'pass',
      statusLabel: '안전',
      summary: 'robots.txt에 관리자·백업·설정 파일 등 민감 경로가 노출되지 않았습니다.',
      detail: robotsTxt ? 'robots.txt 확인 완료' : 'robots.txt 없음 또는 민감 경로 없음',
      fixGuide: '',
    });
  }

  score = Math.max(0, Math.min(100, score));
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 65) grade = 'C';
  else if (score >= 50) grade = 'D';

  const statusCounts = { pass: 0, info: 0, warn: 0, danger: 0 };
  for (const c of checks) {
    if (statusCounts[c.status] !== undefined) statusCounts[c.status] += 1;
  }

  const actionItems = checks.filter((c) => c.fixGuide);
  const requestMessage = buildVendorRequestMessage(hostname, platforms, grade, score, actionItems);

  return { score, grade, platforms, statusCounts, checks, requestMessage };
}

function buildVendorRequestMessage(hostname, platforms, grade, score, actionItems) {
  if (actionItems.length === 0) {
    return `[${hostname}] 기본 외부 보안 점검 결과 ${score}점(${grade}등급, 환경: ${platforms.join(', ')})으로, 당장 외주사나 호스팅사에 수정 요청할 긴급 항목이 없습니다.`;
  }

  const lines = [
    `안녕하세요. 저희 홈페이지(${hostname}, 환경: ${platforms.join(', ')}) 기본 보안 점검 결과 아래 항목 보완을 요청드립니다.`,
    '',
  ];
  actionItems.forEach((item, idx) => {
    lines.push(`${idx + 1}. [${item.category}] ${item.summary}`);
    lines.push(`   - 요청 사항: ${item.fixGuide}`);
  });
  lines.push('');
  lines.push('적용 가능 여부와 소요 일정 회신 부탁드립니다. 감사합니다.');
  return lines.join('\n');
}

const VERIFY_SECRET = process.env.VERIFY_SECRET || crypto.randomBytes(32).toString('hex');

export function generateVerificationToken(hostname) {
  const hash = crypto
    .createHmac('sha256', VERIFY_SECRET)
    .update(`smb-sec-verify:${hostname}:${new Date().toISOString().slice(0, 10)}`)
    .digest('hex')
    .slice(0, 16);
  return `smb-sec-verify=${hash}`;
}

export async function scanDomain(rawInput) {
  const { hostname, targetPath, displayTarget } = parseTargetUrl(rawInput);
  const resolvedIp = await resolvePublicIp(hostname);
  const startedAt = Date.now();

  const [tlsInfo, dnsEmail, httpsResult, httpResult, robotsResult] = await Promise.all([
    inspectTlsCertificate(hostname),
    inspectDnsEmailSecurity(hostname),
    fetchWithRedirects(`https://${hostname}${targetPath}`, { maxBytes: MAX_HTML_BYTES }).catch((err) => ({
      error: err?.message || 'HTTPS 요청 실패',
    })),
    fetchWithRedirects(`http://${hostname}${targetPath}`, { maxBytes: 4096 }).catch((err) => ({
      error: err?.message || 'HTTP 요청 실패',
    })),
    fetchWithRedirects(`https://${hostname}/robots.txt`, { maxBytes: MAX_ROBOTS_BYTES }).catch(() => ({
      bodyText: '',
      statusCode: 0,
    })),
  ]);

  const httpRedirect = {
    redirectsToHttps:
      !httpResult.error && typeof httpResult.finalUrl === 'string' && httpResult.finalUrl.startsWith('https://'),
    finalUrl: httpResult.finalUrl || null,
    error: httpResult.error || null,
  };

  const activeResponse = !httpsResult.error ? httpsResult : !httpResult.error ? httpResult : {};
  const robotsTxt = robotsResult?.statusCode === 200 ? robotsResult.bodyText || '' : '';

  const evaluation = evaluateFindings({
    hostname,
    httpRedirect,
    tlsInfo,
    headers: activeResponse.headers || {},
    dnsEmail,
    html: activeResponse.bodyText || '',
    robotsTxt,
  });

  return {
    hostname,
    targetPath,
    displayTarget,
    resolvedIp,
    checkedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    finalUrl: activeResponse.finalUrl || `https://${hostname}${targetPath}`,
    httpStatus: activeResponse.statusCode || null,
    score: evaluation.score,
    grade: evaluation.grade,
    platforms: evaluation.platforms,
    statusCounts: evaluation.statusCounts,
    checks: evaluation.checks,
    requestMessage: evaluation.requestMessage,
    ownershipToken: generateVerificationToken(hostname),
  };
}
