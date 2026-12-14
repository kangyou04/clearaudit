/**
 * Multi-Engine Finding Normalizer, Deduplicator, and SARIF 2.1.0 Exporter
 * Ensures overlapping findings from Stage 1, Deep Crawler, Nuclei, Trivy, and Strix
 * are merged into a single deduplicated, cross-verified report.
 */

const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_LABELS_KO = {
  critical: '치명',
  high: '높음',
  medium: '보통',
  low: '낮음',
  info: '참고',
};

const SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

export function normalizeSeverity(raw) {
  const s = String(raw || 'info').toLowerCase().trim();
  if (s === 'critical' || s === 'danger') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium' || s === 'warn' || s === 'warning') return 'medium';
  if (s === 'low') return 'low';
  return 'info';
}

/**
 * Convert Stage 1 check array into canonical finding records (excluding 'pass' checks).
 */
export function convertStage1ToFindings(stage1Result) {
  const findings = [];
  const baseLocation = `https://${stage1Result.hostname}${stage1Result.targetPath || '/'}`;

  for (const check of stage1Result.checks || []) {
    if (check.status === 'pass') continue;
    let severity = 'info';
    if (check.status === 'danger') severity = check.id === 'client-secrets' ? 'critical' : 'high';
    else if (check.status === 'warn') severity = 'medium';
    else if (check.status === 'info') severity = check.statusLabel === '참고' ? 'info' : 'low';

    findings.push({
      source: 'stage1-passive',
      severity,
      category: check.category,
      title: check.summary,
      location: baseLocation,
      evidence: check.detail || '',
      remediation: check.fixGuide || '',
      fingerprint: `stage1:${check.id}`,
    });
  }
  return findings;
}

/**
 * Deduplicate findings across multiple engines by (category + normalized location + fingerprint).
 * Merges confirming sources so multi-engine hits show higher confidence without duplicate noise.
 */
export function deduplicateFindings(rawFindings = []) {
  const mergedMap = new Map();

  for (const item of rawFindings) {
    const severity = normalizeSeverity(item.severity);
    const normLoc = String(item.location || '').toLowerCase().replace(/\/$/, '');
    const fp = String(item.fingerprint || item.title || '').toLowerCase().trim();
    const dedupKey = `${normLoc}||${fp}`;

    if (mergedMap.has(dedupKey)) {
      const existing = mergedMap.get(dedupKey);
      if (item.source && !existing.sources.includes(item.source)) {
        existing.sources.push(item.source);
      }
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = severity;
        existing.severityLabel = SEVERITY_LABELS_KO[severity];
      }
      if (item.evidence && !existing.evidence.includes(item.evidence)) {
        existing.evidence = [existing.evidence, item.evidence].filter(Boolean).join(' | ');
      }
      if (!existing.remediation && item.remediation) {
        existing.remediation = item.remediation;
      }
      existing.crossVerified = existing.sources.length >= 2;
    } else {
      mergedMap.set(dedupKey, {
        id: `F-${String(mergedMap.size + 1).padStart(3, '0')}`,
        severity,
        severityLabel: SEVERITY_LABELS_KO[severity],
        category: item.category || '일반 보안',
        title: item.title || '보안 이슈 감지',
        location: item.location || '',
        evidence: item.evidence || '',
        remediation: item.remediation || '',
        sources: item.source ? [item.source] : ['unknown'],
        crossVerified: false,
      });
    }
  }

  const list = Array.from(mergedMap.values()).sort((a, b) => {
    const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (diff !== 0) return diff;
    return Number(b.crossVerified) - Number(a.crossVerified);
  });

  // Re-number sequentially after severity sort
  list.forEach((f, idx) => {
    f.id = `F-${String(idx + 1).padStart(3, '0')}`;
  });

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of list) {
    severityCounts[f.severity] += 1;
  }

  return {
    findings: list,
    severityCounts,
    rawCount: rawFindings.length,
    deduplicatedCount: rawFindings.length - list.length,
  };
}

/**
 * Export deduplicated findings as standard SARIF 2.1.0 (compatible with GitHub Security / CI).
 */
export function buildSarifReport({ hostname, findings }) {
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'ClearAudit-Stage2',
            version: '1.0.0',
            informationUri: 'http://127.0.0.1:4180',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.id,
          level: SARIF_LEVEL[f.severity] || 'note',
          message: {
            text: `[${f.category}] ${f.title}${f.remediation ? ` — 조치: ${f.remediation}` : ''}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location || `https://${hostname}/` },
              },
            },
          ],
          properties: {
            severity: f.severity,
            sources: f.sources,
            crossVerified: f.crossVerified,
            evidence: f.evidence,
          },
        })),
      },
    ],
  };
}
