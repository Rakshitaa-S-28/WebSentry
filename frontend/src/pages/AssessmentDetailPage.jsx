import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import { assessmentsApi, findingsApi, scannersApi } from '../services/api.js';
import DashboardLayout from '../layouts/DashboardLayout.jsx';
import Badge from '../components/ui/Badge.jsx';
import Button from '../components/ui/Button.jsx';
import {
  SEVERITY_BADGE_MAP,
  TERMINAL_STATUSES,
  formatAssessmentStatusLabel,
  formatBytes,
  formatCoverageLabel,
  formatDate,
  formatDuration,
  formatStageLabel,
} from '../utils/formatters.js';
import styles from './AssessmentDetailPage.module.css';

const POLL_INTERVAL_MS = 2500;

/**
 * Assessment detail page with live run trigger, non-overlapping progress polling,
 * scanner availability status, inline cancel confirmation, embedded findings,
 * and chronological audit scan_logs.
 */
export default function AssessmentDetailPage() {
  const { assessmentId } = useParams();
  const location = useLocation();
  const justCreated = Boolean(location.state?.justCreated);

  const [assessment, setAssessment] = useState(null);
  const [logs, setLogs] = useState([]);
  const [findings, setFindings] = useState([]);
  const [scannerInfo, setScannerInfo] = useState(null);
  const [scannerLoading, setScannerLoading] = useState(true);

  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [showCancelConfirm, setShowCancelConfirm] = useState(false);
  const [actionMessage, setActionMessage] = useState('');
  const [error, setError] = useState('');

  const pollInFlightRef = useRef(false);
  const activeControllerRef = useRef(null);
  const startLockRef = useRef(false);
  const isMountedRef = useRef(true);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
      if (activeControllerRef.current) {
        activeControllerRef.current.abort();
        activeControllerRef.current = null;
      }
      pollInFlightRef.current = false;
    };
  }, []);

  const fetchScannerInfo = useCallback(async (assessmentType, signal) => {
    if (!assessmentType) return;
    setScannerLoading(true);
    try {
      const res = await scannersApi.status({ signal });
      if (!isMountedRef.current || signal?.aborted) return;
      const match = (res.items || []).find(
        (item) => item.assessment_type === assessmentType
      );
      setScannerInfo(match || null);
    } catch {
      if (isMountedRef.current && !signal?.aborted) setScannerInfo(null);
    } finally {
      if (isMountedRef.current && !signal?.aborted) setScannerLoading(false);
    }
  }, []);

  const loadDetails = useCallback(
    async ({ silent = false } = {}) => {
      if (!assessmentId) return;
      // Skip overlapping background polls, but allow explicit/initial loads
      // to abort any superseded or StrictMode-aborted request cleanly.
      if (silent && pollInFlightRef.current) return;
      if (!silent && activeControllerRef.current) {
        activeControllerRef.current.abort();
      }

      const controller = new AbortController();
      activeControllerRef.current = controller;
      pollInFlightRef.current = true;
      const { signal } = controller;

      if (!silent) {
        setLoading(true);
        setError('');
      }
      try {
        const [asmData, logData, findData] = await Promise.all([
          assessmentsApi.getById(assessmentId, { signal }),
          assessmentsApi.getLogs(assessmentId, { limit: 100 }, { signal }),
          findingsApi.list({ assessment_id: assessmentId, limit: 100 }, { signal }),
        ]);
        if (!isMountedRef.current || signal.aborted || activeControllerRef.current !== controller) {
          return;
        }
        setAssessment(asmData);
        setLogs(logData.items || []);
        setFindings(findData.items || []);
        if (!silent) {
          fetchScannerInfo(asmData.assessment_type, signal);
        }
      } catch (err) {
        if (!isMountedRef.current || signal.aborted || err?.name === 'AbortError') return;
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load assessment details.'
        );
      } finally {
        if (activeControllerRef.current === controller) {
          activeControllerRef.current = null;
          pollInFlightRef.current = false;
          if (!silent && isMountedRef.current && !signal.aborted) {
            setLoading(false);
          }
        }
      }
    },
    [assessmentId, fetchScannerInfo]
  );

  useEffect(() => {
    loadDetails({ silent: false });
    return () => {
      if (activeControllerRef.current) {
        activeControllerRef.current.abort();
        activeControllerRef.current = null;
      }
      pollInFlightRef.current = false;
    };
  }, [loadDetails]);

  // Poll GET /api/assessments/{id} strictly while status === 'running'.
  useEffect(() => {
    if (!assessment || assessment.status !== 'running') return undefined;
    const timer = window.setInterval(() => {
      loadDetails({ silent: true });
    }, POLL_INTERVAL_MS);
    return () => {
      window.clearInterval(timer);
    };
  }, [assessment?.status, loadDetails]);

  async function handleStartScan() {
    if (!assessment || startLockRef.current) return;
    startLockRef.current = true;
    setStarting(true);
    setError('');
    setActionMessage('');
    try {
      const accepted = await assessmentsApi.run(assessment.assessment_id);
      if (!isMountedRef.current) return;
      setActionMessage(
        accepted?.message || 'Assessment execution started in the background.'
      );
      await loadDetails({ silent: true });
    } catch (err) {
      if (!isMountedRef.current) return;
      setError(
        err instanceof Error ? err.message : 'Unable to start assessment scan.'
      );
    } finally {
      startLockRef.current = false;
      if (isMountedRef.current) setStarting(false);
    }
  }

  async function handleConfirmCancel() {
    if (!assessment) return;
    setCancelling(true);
    setError('');
    setActionMessage('');
    try {
      const updated = await assessmentsApi.cancel(assessment.assessment_id);
      if (!isMountedRef.current) return;
      setShowCancelConfirm(false);
      setAssessment(updated);
      setActionMessage('Assessment cancellation confirmed.');
      await loadDetails({ silent: true });
    } catch (err) {
      if (!isMountedRef.current) return;
      setError(err instanceof Error ? err.message : 'Unable to cancel assessment.');
    } finally {
      if (isMountedRef.current) setCancelling(false);
    }
  }

  const status = assessment?.status;
  const isTerminal = status ? TERMINAL_STATUSES.has(status) : false;
  const canCancel = status === 'queued' || status === 'running';
  const canRun =
    status === 'queued' &&
    Boolean(assessment?.target_authorized) &&
    Boolean(scannerInfo?.available) &&
    !starting;

  const startDisabledReason = (() => {
    if (status !== 'queued') return '';
    if (starting) return 'Scan start request is in progress.';
    if (!assessment?.target_authorized) {
      return 'Target authorization confirmation is missing. Scans require explicit permission before running.';
    }
    if (scannerLoading) {
      return 'Checking whether the assigned scanner engine is available…';
    }
    if (!scannerInfo) {
      return 'Unable to confirm scanner engine availability right now. Click Refresh to check again.';
    }
    if (!scannerInfo.available) {
      return `${scannerInfo.module_name} is currently unavailable: ${scannerInfo.reason}`;
    }
    return '';
  })();

  const metadata = assessment?.input_metadata || null;
  const progressPct = Math.max(
    0,
    Math.min(100, Number(assessment?.progress_percent ?? 0))
  );

  function renderStatusBanner() {
    if (!assessment) return null;
    if (status === 'queued') {
      if (!assessment.target_authorized) {
        return (
          <div className={styles.warnBox} role="status">
            <strong>Not Scanned (Queued) — authorization required.</strong>{' '}
            This assessment has only been saved; no scanner has run.{' '}
            <strong>Start Scan</strong> is disabled until target authorization is confirmed.
          </div>
        );
      }
      if (scannerLoading) {
        return (
          <div className={styles.notice}>
            <strong>Not Scanned (Queued) — checking scanner availability…</strong>{' '}
            Your input is saved, and no scan starts automatically.
          </div>
        );
      }
      if (scannerInfo && !scannerInfo.available) {
        return (
          <div className={styles.warnBox} role="status">
            <strong>Not Scanned (Queued) — {scannerInfo.module_name} is unavailable.</strong>{' '}
            No scan has run. <strong>Start Scan</strong> is disabled because:{' '}
            {scannerInfo.reason}
          </div>
        );
      }
      if (!scannerInfo) {
        return (
          <div className={styles.warnBox} role="status">
            <strong>Not Scanned (Queued) — scanner status unknown.</strong>{' '}
            Click <strong>Refresh</strong> to verify scanner availability before starting.
          </div>
        );
      }
      return (
        <div className={styles.notice}>
          <strong>Not Scanned (Queued) — ready to run.</strong>{' '}
          Your input has been validated and saved, but no scan starts automatically.{' '}
          {scannerInfo.module_name} is available — click <strong>Start Scan</strong> to
          begin analysis.
        </div>
      );
    }
    if (status === 'running') {
      return (
        <div className={styles.notice} role="status" aria-live="polite">
          <div className={styles.progressHeader}>
            <span>
              <strong>Running</strong> via{' '}
              {assessment.scanner_name || scannerInfo?.module_name || 'assigned engine'} ·{' '}
              Stage: {formatStageLabel(assessment.progress_stage)}
            </span>
            <span className={styles.mono}>{progressPct}%</span>
          </div>
          <div className={styles.progressTrack}>
            <div
              className={styles.progressFill}
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>
      );
    }
    if (status === 'completed') {
      const cov = assessment.scan_coverage;
      const count = assessment.findings_count ?? findings.length;
      const isLimited =
        cov &&
        ['partial', 'target_blocked', 'target_inaccessible'].includes(
          cov.coverage_status
        );
      if (isLimited) {
        return (
          <div className={styles.warnBox} role="status">
            <strong>
              Completed with {formatCoverageLabel(cov.coverage_status)}
            </strong>{' '}
            in {formatDuration(assessment.duration_ms)} —{' '}
            <strong>{count}</strong> normalized finding(s). Check the Scan Coverage
            panel below before interpreting results.
          </div>
        );
      }
      return (
        <div className={styles.successBox} role="status">
          <strong>Completed</strong> in {formatDuration(assessment.duration_ms)} with{' '}
          <strong>{count}</strong> normalized finding(s)
          {count === 0
            ? ' within the executed scope (this does not prove the target is vulnerability-free).'
            : '.'}
        </div>
      );
    }
    if (status === 'failed') {
      return (
        <div className={styles.errorBox} role="alert">
          <strong>Scan failed:</strong>{' '}
          {assessment.error_details || 'The scanner encountered an unexpected error.'}
        </div>
      );
    }
    if (status === 'cancelled') {
      return (
        <div className={styles.notice}>
          <strong>Cancelled.</strong> This assessment was stopped before completion.
        </div>
      );
    }
    return null;
  }

  return (
    <DashboardLayout activeTab="assessments" title="Assessment Details">
      <div className={styles.stack}>
        <div className={styles.topActions}>
          <Button variant="secondary" size="sm" to="/dashboard?tab=assessments">
            Back to Assessments
          </Button>
          <div className={styles.rightActions}>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => loadDetails({ silent: false })}
              disabled={loading}
            >
              {loading ? 'Refreshing…' : 'Refresh'}
            </Button>
            {status === 'queued' && (
              <Button
                variant="primary"
                size="sm"
                onClick={handleStartScan}
                disabled={!canRun}
                title={startDisabledReason || 'Start this security assessment scan'}
              >
                {starting ? 'Starting…' : 'Start Scan'}
              </Button>
            )}
            {canCancel && !showCancelConfirm && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setShowCancelConfirm(true)}
                disabled={cancelling}
              >
                Cancel Assessment
              </Button>
            )}
          </div>
        </div>

        {showCancelConfirm && canCancel && (
          <div className={styles.confirmBox} role="alertdialog" aria-label="Confirm cancellation">
            <span>
              Are you sure you want to cancel this assessment? This action cannot be undone.
            </span>
            <div className={styles.rightActions}>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setShowCancelConfirm(false)}
                disabled={cancelling}
              >
                Keep Running
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={handleConfirmCancel}
                disabled={cancelling}
              >
                {cancelling ? 'Cancelling…' : 'Confirm Cancel'}
              </Button>
            </div>
          </div>
        )}

        {justCreated && assessment && !error && !actionMessage && status === 'queued' && (
          <div className={styles.successBox} role="status">
            Input validated and queued as{' '}
            <span className={styles.mono}>{assessment.assessment_id}</span>.{' '}
            <strong>No scan has started yet</strong> — review the details below and click{' '}
            <strong>Start Scan</strong> when ready.
          </div>
        )}

        {actionMessage && !error && (
          <div className={styles.successBox} role="status">
            {actionMessage}
          </div>
        )}

        {error && (
          <div className={styles.errorBox} role="alert">
            {error}
          </div>
        )}

        {loading && !assessment && (
          <div className={styles.panel}>
            <div className={styles.emptyState}>Loading assessment details…</div>
          </div>
        )}

        {assessment && (
          <>
            {renderStatusBanner()}

            <div className={styles.statusLegend}>
              <span><strong>Not Scanned:</strong> saved only, waiting for Start Scan</span>
              <span><strong>In Progress:</strong> scanner running</span>
              <span><strong>Completed:</strong> finished (review findings &amp; coverage)</span>
              <span><strong>Failed / Cancelled:</strong> stopped before completion</span>
            </div>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <div className={styles.titleRow}>
                  <h2 className={styles.panelTitle}>{assessment.input_reference}</h2>
                  <Badge variant="tag-blue">{assessment.assessment_type}</Badge>
                </div>
                <Badge
                  variant={
                    status === 'completed'
                      ? 'tag-cyan'
                      : status === 'failed'
                        ? 'critical'
                        : status === 'cancelled'
                          ? 'info'
                          : 'tool'
                  }
                >
                  {formatAssessmentStatusLabel(assessment.status)}
                </Badge>
              </div>

              <dl className={styles.metaGrid}>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Assessment ID</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {assessment.assessment_id}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Input Type</dt>
                  <dd className={styles.metaValue}>{assessment.input_type}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Authorization Confirmed</dt>
                  <dd className={styles.metaValue}>
                    {assessment.target_authorized ? 'Yes' : 'No'}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Scanner Engine</dt>
                  <dd className={styles.metaValue}>
                    {assessment.scanner_name ||
                      (status === 'queued' ? 'Not executed yet' : '—')}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Progress Stage</dt>
                  <dd className={styles.metaValue}>
                    {formatStageLabel(assessment.progress_stage)}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Duration</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {formatDuration(assessment.duration_ms)}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Created At</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {formatDate(assessment.created_at)}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Findings Count</dt>
                  <dd className={styles.metaValue}>{assessment.findings_count ?? 0}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Completed At</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {formatDate(assessment.completed_at)}
                  </dd>
                </div>
              </dl>
            </section>

            {metadata && (
              <section className={styles.panel}>
                <div className={styles.panelHeader}>
                  <h2 className={styles.panelTitle}>Validated File Metadata</h2>
                  <Badge variant="tool">{metadata.validated_format || 'file'}</Badge>
                </div>

                <dl className={styles.metaGrid}>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Display Name</dt>
                    <dd className={`${styles.metaValue} ${styles.mono}`}>
                      {metadata.display_name || '—'}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>File Size</dt>
                    <dd className={`${styles.metaValue} ${styles.mono}`}>
                      {formatBytes(metadata.size_bytes)}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Extracted Archive Files</dt>
                    <dd className={styles.metaValue}>
                      {metadata.extracted_files_count ?? 0}
                    </dd>
                  </div>
                  <div className={`${styles.metaItem} ${styles.metaSpanFull}`}>
                    <dt className={styles.metaLabel}>SHA-256 Digest</dt>
                    <dd className={`${styles.metaValue} ${styles.mono} ${styles.wrapAll}`}>
                      {metadata.sha256 || '—'}
                    </dd>
                  </div>
                </dl>
              </section>
            )}

            {assessment.scan_coverage && (
              <section className={styles.panel}>
                <div className={styles.panelHeader}>
                  <h2 className={styles.panelTitle}>Scan Coverage &amp; Reachability</h2>
                  <Badge
                    variant={
                      assessment.scan_coverage.coverage_status === 'full'
                        ? 'tag-cyan'
                        : assessment.scan_coverage.coverage_status === 'failed' ||
                            assessment.scan_coverage.coverage_status === 'target_blocked' ||
                            assessment.scan_coverage.coverage_status === 'target_inaccessible'
                          ? 'critical'
                          : 'medium'
                    }
                  >
                    {formatCoverageLabel(assessment.scan_coverage.coverage_status)}
                  </Badge>
                </div>

                <dl className={styles.metaGrid}>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Reachability</dt>
                    <dd className={styles.metaValue}>
                      {assessment.scan_coverage.reachability || '—'}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Preflight HTTP Status</dt>
                    <dd className={`${styles.metaValue} ${styles.mono}`}>
                      {assessment.scan_coverage.http_status ?? '—'}
                      {assessment.scan_coverage.preflight_method
                        ? ` (${assessment.scan_coverage.preflight_method})`
                        : ''}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Spider URLs Found</dt>
                    <dd className={`${styles.metaValue} ${styles.mono}`}>
                      {assessment.scan_coverage.spider_urls_found ?? '—'}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Passive Scan Complete</dt>
                    <dd className={styles.metaValue}>
                      {assessment.scan_coverage.passive_scan_completed === undefined
                        ? '—'
                        : assessment.scan_coverage.passive_scan_completed
                          ? 'Yes'
                          : 'No'}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Scan Mode</dt>
                    <dd className={styles.metaValue}>
                      {assessment.scan_coverage.scan_mode || '—'}
                    </dd>
                  </div>
                  <div className={styles.metaItem}>
                    <dt className={styles.metaLabel}>Redirects Followed</dt>
                    <dd className={`${styles.metaValue} ${styles.mono}`}>
                      {assessment.scan_coverage.redirects_followed ?? '—'}
                    </dd>
                  </div>
                </dl>

                {Array.isArray(assessment.scan_coverage.warnings) &&
                  assessment.scan_coverage.warnings.length > 0 && (
                    <div className={styles.warnBox}>
                      <strong>Coverage Warnings:</strong>{' '}
                      {assessment.scan_coverage.warnings.join(' ')}
                    </div>
                  )}
              </section>
            )}

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Findings</h2>
                <Badge variant="tool">{findings.length} recorded</Badge>
              </div>

              {findings.length === 0 ? (
                <div className={styles.emptyState}>
                  {isTerminal && status === 'completed'
                    ? 'No vulnerabilities were identified within the executed assessment scope. This does not prove the target is vulnerability-free.'
                    : status === 'queued'
                      ? 'Assessment has not been executed yet — no findings exist.'
                      : 'No findings recorded for this assessment yet.'}
                </div>
              ) : (
                <div className={styles.tableWrap}>
                  <table className={styles.table}>
                    <thead>
                      <tr>
                        <th>Vulnerability</th>
                        <th>Severity</th>
                        <th>Source</th>
                        <th>Component</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map((finding) => {
                        const detailUrl = `/findings/${encodeURIComponent(finding.finding_id)}`;
                        const explanation = finding.explanation;
                        const summaryText =
                          explanation?.explanation_available === true &&
                          typeof explanation.summary === 'string'
                            ? explanation.summary.trim()
                            : '';
                        const hasExplanation = Boolean(summaryText);
                        const scannerDescription =
                          typeof finding.description === 'string'
                            ? finding.description.trim()
                            : '';
                        const isInformational =
                          finding.severity === 'Informational';

                        return (
                          <tr key={finding.finding_id}>
                            <td className={styles.primaryCell}>
                              <Link to={detailUrl} className={styles.rowLink}>
                                {finding.title}
                              </Link>
                              {hasExplanation ? (
                                <div className={styles.explanationPreview}>
                                  <p
                                    className={`${styles.previewText} ${
                                      isInformational ? styles.previewInfo : ''
                                    }`}
                                    title={summaryText}
                                  >
                                    {summaryText}
                                  </p>
                                  <div className={styles.previewMeta}>
                                    {isInformational && (
                                      <span className={styles.infoNoteTag}>
                                        Informational note
                                      </span>
                                    )}
                                    <Link
                                      to={detailUrl}
                                      className={styles.explanationLink}
                                    >
                                      View full explanation{' '}
                                      <span aria-hidden="true">→</span>
                                    </Link>
                                  </div>
                                </div>
                              ) : scannerDescription ? (
                                <p
                                  className={styles.scannerDescText}
                                  title={scannerDescription}
                                >
                                  {scannerDescription}
                                </p>
                              ) : null}
                            </td>
                            <td>
                              <Badge
                                variant={
                                  SEVERITY_BADGE_MAP[finding.severity] || 'info'
                                }
                              >
                                {finding.severity}
                              </Badge>
                            </td>
                            <td className={styles.mono}>{finding.source}</td>
                            <td className={`${styles.mono} ${styles.wrapAll}`}>
                              {finding.affected_component}
                            </td>
                            <td>
                              <Badge variant="tool">{finding.status}</Badge>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Audit &amp; Scan Logs</h2>
                <Badge variant="tool">{logs.length} entries</Badge>
              </div>

              {logs.length === 0 ? (
                <div className={styles.emptyState}>No log entries recorded yet.</div>
              ) : (
                <div className={styles.tableWrap}>
                  <table className={styles.table}>
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Level</th>
                        <th>Event</th>
                        <th>Message</th>
                      </tr>
                    </thead>
                    <tbody>
                      {logs.map((entry) => (
                        <tr key={entry.log_id}>
                          <td className={styles.mono}>{formatDate(entry.timestamp)}</td>
                          <td>
                            <Badge
                              variant={
                                entry.level === 'error'
                                  ? 'critical'
                                  : entry.level === 'warning'
                                    ? 'medium'
                                    : 'info'
                              }
                            >
                              {entry.level}
                            </Badge>
                          </td>
                          <td className={styles.mono}>{entry.event}</td>
                          <td className={styles.messageCell}>{entry.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}
      </div>
    </DashboardLayout>
  );
}
