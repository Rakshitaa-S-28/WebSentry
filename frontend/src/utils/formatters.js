// Shared display formatters and safe text extractors for WebSentry UI.
// Never fabricates missing metadata — extracts only values present in backend output.

export const TERMINAL_STATUSES = new Set(['completed', 'failed', 'cancelled']);

export const SEVERITY_BADGE_MAP = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Informational: 'info',
};

export const SEVERITY_OPTIONS = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'Informational',
];

export const SCANNER_SOURCE_OPTIONS = [
  'OWASP ZAP',
  'Semgrep',
  'OSV-Scanner',
  'API Security Assessment',
  'HTTP Traffic Analysis',
  'Configuration Audit',
];

export const FINDING_STATUS_OPTIONS = [
  'open',
  'acknowledged',
  'confirmed',
  'accepted_risk',
  'resolved',
  'false_positive',
];

export function formatFindingStatusLabel(status) {
  if (!status) return 'Open';
  return String(status)
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function formatAssessmentStatusLabel(status) {
  switch (status) {
    case 'queued':
      return 'Not Scanned';
    case 'running':
      return 'In Progress';
    case 'completed':
      return 'Completed';
    case 'failed':
      return 'Failed';
    case 'cancelled':
      return 'Cancelled';
    default:
      return status ? String(status) : 'Unknown';
  }
}

export function formatCoverageLabel(coverageStatus) {
  switch (coverageStatus) {
    case 'full':
      return 'Full Coverage';
    case 'partial':
      return 'Limited / Partial Coverage';
    case 'target_blocked':
      return 'Target Blocked';
    case 'target_inaccessible':
      return 'Target Inaccessible';
    case 'failed':
      return 'Execution Failed';
    default:
      return coverageStatus ? formatStageLabel(coverageStatus) : 'Unknown';
  }
}

export function formatDate(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const mins = Math.floor(seconds / 60);
  const remSec = Math.round(seconds % 60);
  return `${mins}m ${remSec}s`;
}

export function formatStageLabel(stage) {
  if (!stage) return '—';
  return String(stage)
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

/**
 * Extract genuine CVE / CWE / GHSA / WASC / rule identifiers embedded in
 * backend finding text without fabricating anything missing.
 */
export function extractFindingReferences(finding) {
  const haystack = [
    finding?.title || '',
    finding?.category || '',
    finding?.description || '',
    finding?.evidence || '',
  ].join('\n');

  const uniq = (regex) => Array.from(new Set(haystack.match(regex) || []));

  return {
    cves: uniq(/\bCVE-\d{4}-\d{4,}\b/g),
    cwes: uniq(/\bCWE-\d+\b/g),
    ghsas: uniq(/\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b/gi),
    wascs: uniq(/\bWASC-\d+\b/g),
  };
}

/**
 * Parse a backend explanation reference string (e.g. "Label: https://...")
 * into a display label and a validated http/https URL. Returns `url: null`
 * for non-http(s) or malformed links so unsafe protocols are never rendered.
 */
export function parseSafeReferenceLink(raw) {
  const text = String(raw || '').trim();
  if (!text) return { label: '', url: null };

  const match = text.match(/^(.*?)\s*(https?:\/\/\S+)$/i);
  if (!match) {
    return { label: text, url: null };
  }

  const rawLabel = match[1].replace(/[:\-–—]+\s*$/, '').trim();
  const candidateUrl = match[2].replace(/[),.;]+$/, '');

  try {
    const parsed = new URL(candidateUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { label: text, url: null };
    }
    return {
      label: rawLabel || parsed.href,
      url: parsed.href,
    };
  } catch {
    return { label: text, url: null };
  }
}
