/**
 * Stage 2 Authenticated Full-Site Passive Crawler (BFS + Sitemap Index)
 * Runs ONLY after domain ownership verification.
 *  - Supports /sitemap.xml and nested <sitemapindex> child sitemaps
 *  - Follows same-origin links across multiple depths (BFS) up to maxPages (default 100, cap 200)
 *  - Audits every discovered page for exposed API keys, insecure forms, mixed content,
 *    outdated JS libraries, and insecure cookies/CORS
 */

import { execFile } from 'node:child_process';
import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import https from 'node:https';
import { promisify } from 'node:util';
import { isPrivateOrReservedIp, analyzeHtmlPassive } from '../scanner.mjs';

const execFileAsync = promisify(execFile);

const BROWSER_CANDIDATES =
  process.platform === 'win32'
    ? [
        'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
        'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
      ]
    : ['/usr/bin/google-chrome', '/usr/bin/chromium', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'];

async function findLocalBrowser() {
  for (const p of BROWSER_CANDIDATES) {
    try {
      const st = await fs.stat(p);
      if (st.isFile()) return p;
    } catch {
      // continue
    }
  }
  return null;
}

export function looksLikeSpaShell(html, extractedLinksCount) {
  const text = String(html || '');
  if (extractedLinksCount >= 3) return false;
  return /id=["'](?:root|app|__next|__nuxt)["']|<script[^>]+type=["']module["']/i.test(text);
}

async function renderSpaDomWithLocalBrowser(browserPath, url) {
  try {
    const { stdout } = await execFileAsync(
      browserPath,
      ['--headless=new', '--disable-gpu', '--dump-dom', '--virtual-time-budget=4000', url],
      { timeout: 14_000, maxBuffer: 2 * 1024 * 1024 }
    );
    return stdout || '';
  } catch {
    return '';
  }
}

export function sanitizeSessionCookie(raw) {
  const clean = String(raw || '').replace(/[\r\n\0]+/g, '').trim();
  if (!clean) return '';
  if (clean.length > 4096) {
    throw new Error('세션 쿠키 길이가 허용 범위(4KB)를 초과했습니다.');
  }
  return clean;
}

const PAGE_TIMEOUT_MS = 7000;
const MAX_HTML_BYTES = 131072;
const SKIP_EXT_RX = /\.(?:png|jpe?g|gif|webp|svg|ico|css|js|mjs|woff2?|ttf|eot|pdf|zip|gz|tar|mp4|mp3|avi|mov|xml)$/i;
const HIGH_PRIORITY_PATH_RX = /login|signin|auth|join|register|signup|order|pay|checkout|cart|mypage|member|account|board|write|contact|inquiry|admin/i;

/**
 * Normalize dynamic path segments (numeric IDs, UUIDs, dates, long hex/hash slugs)
 * into a canonical template pattern so 5,000 `/product/123` pages collapse to `/product/:id`.
 */
export function normalizeUrlPattern(pathname) {
  const parts = String(pathname || '/')
    .split('/')
    .map((seg) => {
      if (!seg) return '';
      if (/^\d+$/.test(seg)) return ':num';
      if (/^\d{4}-\d{2}-\d{2}$/.test(seg)) return ':date';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return ':uuid';
      if (/^[0-9a-f]{16,}$/i.test(seg)) return ':hash';
      if (/^\d+-[a-z0-9-]+$/i.test(seg)) return ':slug';
      return seg.toLowerCase();
    });
  return parts.join('/') || '/';
}

function fetchHttpsPage(hostname, targetPath, sessionCookie = '') {
  return new Promise((resolve) => {
    const headers = {
      'User-Agent': 'ClearAudit-Stage2Crawler/1.0 (Authorized Owner Scan)',
      Accept: 'text/html,application/xml,text/xml;q=0.9,*/*;q=0.8',
      'Accept-Encoding': 'identity',
    };
    if (sessionCookie) {
      headers.Cookie = sessionCookie;
    }
    const req = https.request(
      {
        hostname,
        port: 443,
        path: targetPath,
        method: 'GET',
        timeout: PAGE_TIMEOUT_MS,
        headers,
        rejectUnauthorized: false,
      },
      (res) => {
        const contentType = String(res.headers['content-type'] || '').toLowerCase();
        const isText =
          contentType.includes('text/') ||
          contentType.includes('xml') ||
          contentType.includes('json') ||
          contentType === '';

        if (!isText || (res.statusCode || 0) >= 400) {
          res.resume();
          resolve({ statusCode: res.statusCode || 0, headers: res.headers, body: '' });
          return;
        }

        const chunks = [];
        let bytes = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf-8'),
          });
        };
        res.on('data', (chunk) => {
          if (bytes < MAX_HTML_BYTES) {
            chunks.push(chunk.subarray(0, MAX_HTML_BYTES - bytes));
            bytes += chunk.length;
          }
          if (bytes >= MAX_HTML_BYTES) {
            res.destroy();
            finish();
          }
        });
        res.on('end', finish);
        res.on('close', finish);
      }
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ statusCode: 0, headers: {}, body: '' });
    });
    req.on('error', () => resolve({ statusCode: 0, headers: {}, body: '' }));
    req.end();
  });
}

export function extractSameOriginPaths(html, hostname, limit = 100) {
  const found = new Set();
  const rx = /<a[^>]+href=["']([^"'#]+)["']/gi;
  let m;
  while ((m = rx.exec(String(html || ''))) !== null && found.size < limit) {
    const rawHref = m[1].trim();
    if (!rawHref || /^(?:mailto:|tel:|javascript:)/i.test(rawHref)) continue;
    try {
      const u = new URL(rawHref, `https://${hostname}/`);
      if (u.hostname.toLowerCase() !== hostname.toLowerCase()) continue;
      if (SKIP_EXT_RX.test(u.pathname)) continue;
      const cleanPath = u.pathname || '/';
      if (cleanPath !== '/') found.add(cleanPath);
    } catch {
      // ignore invalid href
    }
  }
  return Array.from(found);
}

export function extractSitemapPaths(xml, hostname, limit = 200) {
  const found = new Set();
  const rx = /<loc>\s*([^<]+)\s*<\/loc>/gi;
  let m;
  while ((m = rx.exec(String(xml || ''))) !== null && found.size < limit) {
    try {
      const u = new URL(m[1].trim());
      if (u.hostname.toLowerCase() !== hostname.toLowerCase()) continue;
      if (SKIP_EXT_RX.test(u.pathname)) continue;
      const cleanPath = u.pathname || '/';
      if (cleanPath !== '/') found.add(cleanPath);
    } catch {
      // ignore
    }
  }
  return Array.from(found);
}

function extractChildSitemaps(xml, hostname, limit = 5) {
  if (!/<sitemapindex/i.test(String(xml || ''))) return [];
  const found = [];
  const rx = /<loc>\s*([^<]+)\s*<\/loc>/gi;
  let m;
  while ((m = rx.exec(String(xml || ''))) !== null && found.length < limit) {
    try {
      const u = new URL(m[1].trim());
      if (u.hostname.toLowerCase() === hostname.toLowerCase()) {
        found.push(u.pathname);
      }
    } catch {
      // ignore
    }
  }
  return found;
}

function auditPageResponse(hostname, pagePath, res, findings) {
  const analysis = analyzeHtmlPassive(res.body);
  const location = `https://${hostname}${pagePath}`;

  if (analysis.exposedSecrets.length > 0) {
    findings.push({
      source: 'deep-crawler',
      severity: 'critical',
      category: 'API 키·비밀키 노출',
      title: `페이지 소스에서 민감 키 노출 (${analysis.exposedSecrets.join(', ')})`,
      location,
      evidence: `탐지 패턴: ${analysis.exposedSecrets.join(', ')}`,
      remediation: '노출된 키를 즉시 폐기·재발급하고 서버 환경변수로 이전하세요.',
      fingerprint: `secret:${analysis.exposedSecrets.sort().join(',')}`,
    });
  }

  if (analysis.insecureForms.length > 0) {
    findings.push({
      source: 'deep-crawler',
      severity: 'high',
      category: '비암호화 입력 폼',
      title: '페이지 입력 폼이 http:// 평문으로 전송됨',
      location,
      evidence: `form action: ${analysis.insecureForms[0]}`,
      remediation: '모든 입력 폼(로그인·회원가입·주문·문의)의 전송 주소를 https://로 변경하세요.',
      fingerprint: `insecure-form:${analysis.insecureForms[0]}`,
    });
  }

  if (analysis.mixedScripts.length > 0) {
    findings.push({
      source: 'deep-crawler',
      severity: 'medium',
      category: '혼합 콘텐츠 (스크립트)',
      title: 'HTTPS 페이지에서 http:// 외부 스크립트/프레임 로드',
      location,
      evidence: analysis.mixedScripts[0],
      remediation: '외부 스크립트·iframe 주소를 https://로 교체하세요.',
      fingerprint: `mixed-script:${analysis.mixedScripts[0]}`,
    });
  }

  if (analysis.outdatedLibs.length > 0) {
    findings.push({
      source: 'deep-crawler',
      severity: 'medium',
      category: '구버전 라이브러리',
      title: `취약 구버전 스크립트 사용 (${analysis.outdatedLibs[0]})`,
      location,
      evidence: analysis.outdatedLibs.join(', '),
      remediation: 'jQuery 등 프론트엔드 라이브러리를 최신 보안 패치 버전으로 업데이트하세요.',
      fingerprint: `outdated-lib:${analysis.outdatedLibs[0]}`,
    });
  }

  const rawCookies = res.headers['set-cookie'];
  const cookies = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const badCookies = cookies.filter((c) => {
    const l = c.toLowerCase();
    return !l.includes('secure') || !l.includes('httponly');
  });
  if (badCookies.length > 0) {
    findings.push({
      source: 'deep-crawler',
      severity: 'medium',
      category: '쿠키 보안 속성',
      title: `페이지 쿠키 ${badCookies.length}개에 Secure/HttpOnly 누락`,
      location,
      evidence: badCookies[0].split(';')[0],
      remediation: '세션/인증 쿠키에 Secure, HttpOnly, SameSite=Lax 속성을 적용하세요.',
      fingerprint: `cookie-flags:${badCookies[0].split('=')[0]}`,
    });
  }
}

export async function runDeepPassiveCrawl(
  hostname,
  { maxPages = 100, maxDepth = 3, maxPerPattern = 3, sessionCookie = '' } = {}
) {
  const cap = Math.min(200, Math.max(5, Number(maxPages) || 100));
  const cleanCookie = sanitizeSessionCookie(sessionCookie);
  const ips = await dns.lookup(hostname, { all: true }).catch(() => []);
  if (!ips.length || ips.some((r) => isPrivateOrReservedIp(r.address))) {
    throw new Error('공인 도메인만 크롤링할 수 있습니다.');
  }

  const visited = new Set(['/']);
  const patternCounts = new Map([['/', 1]]);
  let skippedPatternDuplicates = 0;
  let spaRendered = false;
  const scannedPages = ['/'];
  const findings = [];
  const queue = []; // { path, depth, priority }

  const enqueue = (p, depth) => {
    if (!p || visited.has(p) || depth > maxDepth) return;
    if (visited.size + queue.length >= cap * 3) return;
    const pattern = normalizeUrlPattern(p);
    const currentPatternCount = patternCounts.get(pattern) || 0;
    if (currentPatternCount >= maxPerPattern) {
      skippedPatternDuplicates += 1;
      return;
    }
    visited.add(p);
    patternCounts.set(pattern, currentPatternCount + 1);
    const priority = HIGH_PRIORITY_PATH_RX.test(p) ? 0 : 1;
    queue.push({ path: p, depth, priority });
  };

  // Seed 1: Homepage + /sitemap.xml
  const [homeRes, sitemapRes] = await Promise.all([
    fetchHttpsPage(hostname, '/', cleanCookie),
    fetchHttpsPage(hostname, '/sitemap.xml', cleanCookie),
  ]);

  if (homeRes.statusCode >= 200 && homeRes.statusCode < 400) {
    let homeLinks = extractSameOriginPaths(homeRes.body, hostname, 150);

    // Auto SPA Headless fallback using already-installed Chrome/Edge (0 npm dependencies)
    if (looksLikeSpaShell(homeRes.body, homeLinks.length)) {
      const browserPath = await findLocalBrowser();
      if (browserPath) {
        const renderedDom = await renderSpaDomWithLocalBrowser(browserPath, `https://${hostname}/`);
        if (renderedDom) {
          spaRendered = true;
          homeLinks = extractSameOriginPaths(renderedDom, hostname, 150);
          auditPageResponse(hostname, '/', { ...homeRes, body: renderedDom }, findings);
        }
      }
    }

    for (const p of homeLinks) {
      enqueue(p, 1);
    }
  }

  if (sitemapRes.statusCode === 200 && sitemapRes.body) {
    const childSitemaps = extractChildSitemaps(sitemapRes.body, hostname, 5);
    if (childSitemaps.length > 0) {
      const childBodies = await Promise.all(childSitemaps.map((sp) => fetchHttpsPage(hostname, sp, cleanCookie)));
      for (const cb of childBodies) {
        for (const p of extractSitemapPaths(cb.body, hostname, cap * 2)) {
          enqueue(p, 1);
        }
      }
    } else {
      for (const p of extractSitemapPaths(sitemapRes.body, hostname, cap * 2)) {
        enqueue(p, 1);
      }
    }
  }

  // Multi-depth BFS crawl in polite batches of 5 (security-critical paths first)
  while (queue.length > 0 && scannedPages.length < cap) {
    queue.sort((a, b) => a.priority - b.priority || a.depth - b.depth);
    const remaining = cap - scannedPages.length;
    const batch = queue.splice(0, Math.min(5, remaining));

    const results = await Promise.all(
      batch.map(async (item) => ({ ...item, res: await fetchHttpsPage(hostname, item.path, cleanCookie) }))
    );

    for (const { path: pagePath, depth, res } of results) {
      if (res.statusCode < 200 || res.statusCode >= 400) continue;
      scannedPages.push(pagePath);
      auditPageResponse(hostname, pagePath, res, findings);

      if (depth < maxDepth && scannedPages.length < cap) {
        for (const nextPath of extractSameOriginPaths(res.body, hostname, 80)) {
          enqueue(nextPath, depth + 1);
        }
      }
    }
  }

  return {
    scannedPagesCount: scannedPages.length,
    scannedPages,
    uniquePatternsCount: patternCounts.size,
    skippedPatternDuplicates,
    spaRendered,
    authenticatedMode: Boolean(cleanCookie),
    reachedCap: scannedPages.length >= cap && queue.length > 0,
    maxPages: cap,
    findings,
  };
}
