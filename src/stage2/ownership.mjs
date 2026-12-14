/**
 * Stage 2 Domain Ownership Verification & Legal Consent Audit Ledger
 * Supports 3 real verification methods:
 *  1. DNS TXT record on <domain> or _smb-sec-verify.<domain>
 *  2. HTML <meta name="smb-sec-verify" content="smb-sec-verify=..."> on homepage
 *  3. Public file at https://<domain>/.well-known/smb-sec-verify.txt
 *
 * Also supports local-only self-test override via ALLOW_UNVERIFIED_DEV_DOMAINS env var (off by default).
 */

import dns from 'node:dns/promises';
import fs from 'node:fs/promises';
import path from 'node:path';
import https from 'node:https';
import { fileURLToPath } from 'node:url';
import {
  normalizeDomain,
  isPrivateOrReservedIp,
  generateVerificationToken,
} from '../scanner.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_DIR = path.resolve(__dirname, '..', '..', 'data');
const LEDGER_PATH = path.join(DATA_DIR, 'consent-ledger.jsonl');

const VERIFIED_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const verifiedCache = new Map(); // hostname -> { token, method, verifiedAt, expiresAt }

async function ensurePublicDomain(hostname) {
  const records = await dns.lookup(hostname, { all: true }).catch(() => []);
  if (!records.length) {
    throw new Error(`도메인(${hostname})을 찾을 수 없습니다.`);
  }
  for (const r of records) {
    if (isPrivateOrReservedIp(r.address)) {
      throw new Error('내부망 또는 로컬 주소는 인증할 수 없습니다.');
    }
  }
}

function fetchHttpsText(hostname, pathname, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname,
        port: 443,
        path: pathname,
        method: 'GET',
        timeout: 7000,
        headers: {
          'User-Agent': 'ClearAudit-Verifier/1.0',
          'Accept-Encoding': 'identity',
        },
        rejectUnauthorized: true,
      },
      (res) => {
        if ((res.statusCode || 0) >= 400) {
          res.resume();
          resolve({ statusCode: res.statusCode, text: '' });
          return;
        }
        const chunks = [];
        let read = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve({ statusCode: res.statusCode, text: Buffer.concat(chunks).toString('utf-8') });
        };
        res.on('data', (chunk) => {
          if (read < maxBytes) {
            chunks.push(chunk.subarray(0, maxBytes - read));
            read += chunk.length;
          }
          if (read >= maxBytes) {
            res.destroy();
            finish();
          }
        });
        res.on('end', finish);
        res.on('close', finish);
      }
    );
    req.on('timeout', () => req.destroy(new Error('연결 시간 초과')));
    req.on('error', reject);
    req.end();
  });
}

export function getOwnershipChallenge(rawDomain) {
  const hostname = normalizeDomain(rawDomain);
  const token = generateVerificationToken(hostname);
  const check = isDomainVerified(hostname);

  return {
    hostname,
    token,
    verified: check.verified,
    verifiedMethod: check.verified ? check.method : null,
    expiresAt: check.expiresAt ? new Date(check.expiresAt).toISOString() : null,
    instructions: {
      dnsTxt: {
        host: `_smb-sec-verify.${hostname} (또는 ${hostname})`,
        value: token,
      },
      metaTag: `<meta name="smb-sec-verify" content="${token}">`,
      wellKnownFile: {
        url: `https://${hostname}/.well-known/smb-sec-verify.txt`,
        content: token,
      },
    },
  };
}

export async function verifyDomainOwnership(rawDomain, preferredMethod = 'auto') {
  const hostname = normalizeDomain(rawDomain);
  const already = isDomainVerified(hostname);
  if (already.verified && already.method === 'dev-allowlist') {
    return {
      hostname,
      verified: true,
      method: 'owner-allowlist',
      token: generateVerificationToken(hostname),
      expiresAt: null,
    };
  }
  await ensurePublicDomain(hostname);
  const expectedToken = generateVerificationToken(hostname);

  const methodsToTry =
    preferredMethod === 'auto'
      ? ['dns-txt', 'well-known', 'meta-tag']
      : [preferredMethod];

  const failures = [];

  for (const method of methodsToTry) {
    if (method === 'dns-txt') {
      for (const target of [`_smb-sec-verify.${hostname}`, hostname]) {
        try {
          const rows = await dns.resolveTxt(target);
          const flat = rows.map((parts) => parts.join('').trim());
          if (flat.some((val) => val.includes(expectedToken))) {
            return recordVerification(hostname, expectedToken, 'dns-txt');
          }
        } catch {
          // ignore
        }
      }
      failures.push('DNS TXT 레코드에서 인증 토큰을 찾지 못했습니다.');
    }

    if (method === 'well-known') {
      try {
        const res = await fetchHttpsText(hostname, '/.well-known/smb-sec-verify.txt', 2048);
        if (res.statusCode === 200 && res.text.includes(expectedToken)) {
          return recordVerification(hostname, expectedToken, 'well-known');
        }
      } catch {
        // ignore
      }
      failures.push('/.well-known/smb-sec-verify.txt 파일에서 인증 토큰을 찾지 못했습니다.');
    }

    if (method === 'meta-tag') {
      try {
        const res = await fetchHttpsText(hostname, '/', 65536);
        const rx = new RegExp(
          `<meta[^>]+name=["']smb-sec-verify["'][^>]+content=["'][^"']*${expectedToken}[^"']*["']`,
          'i'
        );
        if (res.statusCode === 200 && rx.test(res.text)) {
          return recordVerification(hostname, expectedToken, 'meta-tag');
        }
      } catch {
        // ignore
      }
      failures.push('홈페이지 <meta name="smb-sec-verify"> 태그에서 인증 토큰을 찾지 못했습니다.');
    }
  }

  return {
    hostname,
    verified: false,
    token: expectedToken,
    reason: failures.join(' '),
  };
}

function recordVerification(hostname, token, method) {
  const now = Date.now();
  const entry = {
    hostname,
    token,
    method,
    verifiedAt: now,
    expiresAt: now + VERIFIED_TTL_MS,
  };
  verifiedCache.set(hostname, entry);
  return {
    hostname,
    verified: true,
    method,
    token,
    expiresAt: new Date(entry.expiresAt).toISOString(),
  };
}

export function isDomainVerified(hostname) {
  const lower = String(hostname || '').toLowerCase();
  const devAllow = (process.env.ALLOW_UNVERIFIED_DEV_DOMAINS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (devAllow.includes(lower)) {
    return { verified: true, method: 'dev-allowlist' };
  }

  const entry = verifiedCache.get(lower);
  if (entry && entry.expiresAt > Date.now()) {
    return { verified: true, method: entry.method, expiresAt: entry.expiresAt };
  }
  return { verified: false, method: null };
}

/**
 * Append immutable audit record whenever a Stage 2 assessment is authorized.
 */
export async function appendConsentLedger({ hostname, method, requesterIp, engines, agreedTerms }) {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const record = {
    timestamp: new Date().toISOString(),
    hostname,
    verificationMethod: method,
    requesterIp: requesterIp || 'local',
    engines,
    agreedTerms: Boolean(agreedTerms),
  };
  await fs.appendFile(LEDGER_PATH, `${JSON.stringify(record)}\n`, 'utf-8');
  return record;
}
