/**
 * SMB Security Health Check Server (Zero dependencies)
 * Serves src/web/ and handles POST /api/scan on 127.0.0.1:4180.
 */

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanDomain, normalizeDomain } from './src/scanner.mjs';
import { getOwnershipChallenge, verifyDomainOwnership, isDomainVerified } from './src/stage2/ownership.mjs';
import {
  detectEngineStatus,
  runStage2Assessment,
  validateRepoUrl,
  stageUploadedZip,
  listSavedReports,
  loadSavedReport,
} from './src/stage2/orchestrator.mjs';
import { scanPublicGitHubRepo } from './src/stage3/github-scanner.mjs';

const stage2Jobs = new Map(); // jobId -> { id, status, pct, stepLabel, startedAt, result?, error? }
const MAX_CONCURRENT_STAGE2 = 2;

function countRunningStage2Jobs() {
  let count = 0;
  for (const job of stage2Jobs.values()) {
    if (job.status === 'running') count += 1;
  }
  return count;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const WEB_ROOT = path.resolve(__dirname, 'src', 'web');
const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 4180);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 15;
const rateBuckets = new Map();

function checkRateLimit(clientKey) {
  const now = Date.now();
  const list = (rateBuckets.get(clientKey) || []).filter((ts) => now - ts < RATE_WINDOW_MS);
  if (list.length >= RATE_MAX_REQUESTS) {
    rateBuckets.set(clientKey, list);
    return false;
  }
  list.push(now);
  rateBuckets.set(clientKey, list);
  return true;
}

function resolveSafePath(rootDir, relativePath) {
  const cleaned = relativePath.replace(/^\/+/, '');
  const fullPath = path.resolve(rootDir, cleaned);
  if (fullPath !== rootDir && !fullPath.startsWith(rootDir + path.sep)) {
    return null;
  }
  return fullPath;
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

function sendJson(res, statusCode, payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf-8');
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.byteLength,
  });
  res.end(body);
}

function readRawBody(req, maxBytes = 30 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('파일 크기가 30MB 제한을 초과했습니다.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function readJsonBody(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('요청 크기가 너무 큽니다.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf-8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error('올바른 JSON 요청 형식이 아닙니다.'));
      }
    });
    req.on('error', reject);
  });
}

export function createServer() {
  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', `http://${HOST}:${PORT}`);
      let pathname;
      try {
        pathname = decodeURIComponent(urlObj.pathname);
      } catch {
        sendJson(res, 400, { error: '올바르지 않은 URL 인코딩입니다.' });
        return;
      }

      if (pathname === '/api/scan') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const result = await scanDomain(body.domain);
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || '점검 중 오류가 발생했습니다.' });
        }
        return;
      }

      if (pathname === '/api/github/scan') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const result = await scanPublicGitHubRepo(body.repoUrl);
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || 'GitHub 저장소 점검 중 오류가 발생했습니다.' });
        }
        return;
      }

      if (pathname === '/api/stage2/engines') {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: 'GET 요청만 지원합니다.' });
          return;
        }
        const status = await detectEngineStatus();
        sendJson(res, 200, status);
        return;
      }

      if (pathname === '/api/stage2/challenge') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const challenge = getOwnershipChallenge(body.domain);
          sendJson(res, 200, challenge);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || '인증 토큰 발급에 실패했습니다.' });
        }
        return;
      }

      if (pathname === '/api/stage2/verify') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const result = await verifyDomainOwnership(body.domain, body.method || 'auto');
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || '소유권 확인 중 오류가 발생했습니다.' });
        }
        return;
      }

      if (pathname === '/api/stage2/reports') {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: 'GET 요청만 지원합니다.' });
          return;
        }
        const reports = await listSavedReports(20);
        sendJson(res, 200, { reports, activeJobs: countRunningStage2Jobs(), maxConcurrent: MAX_CONCURRENT_STAGE2 });
        return;
      }

      if (pathname.startsWith('/api/stage2/reports/')) {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: 'GET 요청만 지원합니다.' });
          return;
        }
        try {
          const filename = pathname.slice('/api/stage2/reports/'.length);
          const report = await loadSavedReport(filename);
          sendJson(res, 200, report);
        } catch (err) {
          sendJson(res, 404, { error: err?.message || '리포트를 찾을 수 없습니다.' });
        }
        return;
      }

      if (pathname === '/api/stage2/upload-zip') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        try {
          const filename = decodeURIComponent(req.headers['x-filename'] || 'source.zip');
          const buffer = await readRawBody(req, 30 * 1024 * 1024);
          const staged = await stageUploadedZip({ filename, buffer });
          sendJson(res, 200, staged);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || 'ZIP 파일 업로드에 실패했습니다.' });
        }
        return;
      }

      if (pathname === '/api/stage2/jobs') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        if (countRunningStage2Jobs() >= MAX_CONCURRENT_STAGE2) {
          sendJson(res, 429, {
            error: `현재 동시 정밀 진단 작업(${MAX_CONCURRENT_STAGE2}건)이 모두 실행 중입니다. 잠시 후 다시 시도해 주세요.`,
          });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const hostname = normalizeDomain(body.domain);
          const cleanRepoUrl = validateRepoUrl(body.repoUrl);
          if (!body.agreedTerms) {
            throw new Error('법적 책임 및 본인 소유 사이트 확인 동의에 체크해야 2단계 정밀 진단을 실행할 수 있습니다.');
          }
          const verification = isDomainVerified(hostname);
          if (!verification.verified) {
            throw new Error(
              `도메인(${hostname})의 소유권 인증이 완료되지 않았습니다. 먼저 DNS TXT, 메타태그, 또는 인증 파일로 소유권을 확인해 주세요.`
            );
          }

          const jobId = crypto.randomBytes(8).toString('hex');
          const job = {
            id: jobId,
            hostname,
            status: 'running',
            pct: 5,
            stepLabel: '2단계 정밀 진단 작업을 시작합니다...',
            startedAt: Date.now(),
            result: null,
            error: null,
          };
          stage2Jobs.set(jobId, job);

          // Kick off background assessment without blocking HTTP response
          runStage2Assessment({
            domain: hostname,
            repoUrl: cleanRepoUrl || '',
            zipUploadId: body.zipUploadId || null,
            sessionCookie: typeof body.sessionCookie === 'string' ? body.sessionCookie : '',
            agreedTerms: true,
            selectedEngines: Array.isArray(body.selectedEngines) ? body.selectedEngines : undefined,
            maxPages: body.maxPages,
            requesterIp: clientIp,
            onProgress: ({ pct, stepLabel }) => {
              job.pct = pct;
              job.stepLabel = stepLabel;
            },
          })
            .then((result) => {
              job.status = 'completed';
              job.pct = 100;
              job.stepLabel = '2단계 정밀 진단 완료';
              job.result = result;
            })
            .catch((err) => {
              job.status = 'failed';
              job.error = err?.message || '2단계 진단 중 오류가 발생했습니다.';
            });

          sendJson(res, 202, { jobId, hostname, status: 'running' });
        } catch (err) {
          sendJson(res, 400, { error: err?.message || '2단계 작업 생성 실패' });
        }
        return;
      }

      if (pathname.startsWith('/api/stage2/jobs/')) {
        if (req.method !== 'GET') {
          sendJson(res, 405, { error: 'GET 요청만 지원합니다.' });
          return;
        }
        const jobId = pathname.slice('/api/stage2/jobs/'.length);
        const job = stage2Jobs.get(jobId);
        if (!job) {
          sendJson(res, 404, { error: '진단 작업을 찾을 수 없습니다.' });
          return;
        }
        sendJson(res, 200, {
          id: job.id,
          hostname: job.hostname,
          status: job.status,
          pct: job.pct,
          stepLabel: job.stepLabel,
          elapsedMs: Date.now() - job.startedAt,
          result: job.status === 'completed' ? job.result : null,
          error: job.status === 'failed' ? job.error : null,
        });
        return;
      }

      if (pathname === '/api/stage2/scan') {
        if (req.method !== 'POST') {
          sendJson(res, 405, { error: 'POST 요청만 지원합니다.' });
          return;
        }
        const clientIp = req.socket.remoteAddress || 'local';
        if (!checkRateLimit(clientIp)) {
          sendJson(res, 429, { error: '요청이 너무 많습니다. 1분 후 다시 시도해 주세요.' });
          return;
        }
        try {
          const body = await readJsonBody(req);
          const result = await runStage2Assessment({
            domain: body.domain,
            agreedTerms: Boolean(body.agreedTerms),
            selectedEngines: Array.isArray(body.selectedEngines) ? body.selectedEngines : undefined,
            maxPages: body.maxPages,
            requesterIp: clientIp,
          });
          sendJson(res, 200, result);
        } catch (err) {
          sendJson(res, 400, { error: err?.message || '2단계 정밀 진단 중 오류가 발생했습니다.' });
        }
        return;
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Method Not Allowed');
        return;
      }

      const rel = pathname === '/' ? '/index.html' : pathname;
      const targetPath = resolveSafePath(WEB_ROOT, rel);
      if (!targetPath) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Forbidden');
        return;
      }

      const stat = await fs.stat(targetPath).catch(() => null);
      if (!stat || !stat.isFile()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }

      const ext = path.extname(targetPath).toLowerCase();
      const data = await fs.readFile(targetPath);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Length': data.byteLength,
        'Content-Security-Policy':
          "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
      });
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(data);
      }
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(`Internal Server Error: ${err?.message || 'Unknown error'}`);
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const server = createServer();
  server.listen(PORT, HOST, () => {
    console.log(`ClearAudit 로컬 보안 점검 서버 실행 중: http://${HOST}:${PORT}`);
  });
}
