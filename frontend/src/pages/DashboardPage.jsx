import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  assessmentsApi,
  findingsApi,
  reportsApi,
  scannersApi,
} from '../services/api.js';
import DashboardLayout from '../layouts/DashboardLayout.jsx';
import Badge from '../components/ui/Badge.jsx';
import Button from '../components/ui/Button.jsx';
import {
  FINDING_STATUS_OPTIONS,
  SCANNER_SOURCE_OPTIONS,
  SEVERITY_BADGE_MAP,
  SEVERITY_OPTIONS,
  formatAssessmentStatusLabel,
  formatBytes,
  formatDate,
  formatDuration,
  formatFindingStatusLabel,
} from '../utils/formatters.js';
import styles from './DashboardPage.module.css';

const TAB_TITLES = {
  overview: 'Security Overview',
  assessments: 'Assessments',
  findings: 'Findings',
  reports: 'Reports',
};

const EMPTY_FILTERS = {
  assessment_id: '',
  severity: '',
  source: '',
  status: '',
};

/**
 * Authenticated WebSentry Dashboard connected strictly to live owner-scoped APIs.
 */
export default function DashboardPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialTab = TAB_TITLES[searchParams.get('tab')]
    ? searchParams.get('tab')
    : 'overview';
  const [activeTab, setActiveTabState] = useState(initialTab);

  const [assessments, setAssessments] = useState([]);
  const [findings, setFindings] = useState([]);
  const [filteredFindings, setFilteredFindings] = useState([]);
  const [filteredTotal, setFilteredTotal] = useState(0);
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [findingsLoading, setFindingsLoading] = useState(false);

  const [reports, setReports] = useState([]);
  const [selectedReportAssessmentId, setSelectedReportAssessmentId] = useState('');
  const [generatingFormat, setGeneratingFormat] = useState('');
  const [downloadingReportId, setDownloadingReportId] = useState('');
  const [reportFeedback, setReportFeedback] = useState('');
  const [reportError, setReportError] = useState('');
  const [scanners, setScanners] = useState([]);
  const [scannersLoading, setScannersLoading] = useState(true);
  const [scannersError, setScannersError] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [confirmCancelId, setConfirmCancelId] = useState(null);
  const [cancellingId, setCancellingId] = useState(null);
  const filtersRef = useRef(filters);
  useEffect(() => {
    filtersRef.current = filters;
  }, [filters]);

  useEffect(() => {
    const paramTab = searchParams.get('tab');
    if (paramTab && TAB_TITLES[paramTab]) {
      setActiveTabState(paramTab);
    }
  }, [searchParams]);

  function setActiveTab(tabId) {
    setConfirmCancelId(null);
    setActiveTabState(tabId);
    setSearchParams(tabId === 'overview' ? {} : { tab: tabId }, { replace: true });
  }

  const loadData = useCallback(async () => {
    setLoading(true);
    setScannersLoading(true);
    setError('');
    setScannersError('');

    const [asmResult, findResult, repResult, scanResult] =
      await Promise.allSettled([
        assessmentsApi.list({ limit: 50 }),
        findingsApi.list({ limit: 100 }),
        reportsApi.list({ limit: 50 }),
        scannersApi.status(),
      ]);

    const errors = [];
    if (asmResult.status === 'fulfilled') {
      const asmItems = asmResult.value.items || [];
      setAssessments(asmItems);
      setSelectedReportAssessmentId((prev) => {
        if (prev && asmItems.some((item) => item.assessment_id === prev)) {
          return prev;
        }
        const firstCompleted = asmItems.find((item) => item.status === 'completed');
        return firstCompleted?.assessment_id || asmItems[0]?.assessment_id || '';
      });
    } else {
      errors.push(asmResult.reason?.message || 'Unable to load assessments.');
    }

    if (findResult.status === 'fulfilled') {
      const items = findResult.value.items || [];
      setFindings(items);
      if (!Object.values(filtersRef.current).some(Boolean)) {
        setFilteredFindings(items);
        setFilteredTotal(findResult.value.total ?? items.length);
      }
    } else {
      errors.push(findResult.reason?.message || 'Unable to load findings.');
    }

    if (repResult.status === 'fulfilled') {
      setReports(repResult.value.items || []);
    } else {
      errors.push(repResult.reason?.message || 'Unable to load reports.');
    }

    if (scanResult.status === 'fulfilled') {
      setScanners(scanResult.value.items || []);
    } else {
      setScanners([]);
      setScannersError(
        scanResult.reason?.message || 'Unable to check scanner availability.'
      );
    }

    if (errors.length > 0) {
      setError(errors[0]);
    }
    setLoading(false);
    setScannersLoading(false);
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const loadFilteredFindings = useCallback(async (nextFilters) => {
    setFindingsLoading(true);
    try {
      const res = await findingsApi.list({
        limit: 100,
        assessment_id: nextFilters.assessment_id || undefined,
        severity: nextFilters.severity || undefined,
        source: nextFilters.source || undefined,
        status: nextFilters.status || undefined,
      });
      setFilteredFindings(res.items || []);
      setFilteredTotal(res.total ?? (res.items || []).length);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to filter findings.');
    } finally {
      setFindingsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === 'findings' && Object.values(filters).some(Boolean)) {
      loadFilteredFindings(filters);
    } else if (activeTab === 'findings') {
      setFilteredFindings(findings);
      setFilteredTotal(findings.length);
    }
  }, [activeTab, filters, findings, loadFilteredFindings]);

  async function handleConfirmCancel(assessmentId) {
    setCancellingId(assessmentId);
    setError('');
    try {
      await assessmentsApi.cancel(assessmentId);
      setConfirmCancelId(null);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to cancel assessment.');
    } finally {
      setCancellingId(null);
    }
  }

  async function handleGenerateReport(format) {
    if (!selectedReportAssessmentId) {
      setReportError('Please select a completed assessment first.');
      return;
    }
    const targetAsm = assessments.find(
      (item) => item.assessment_id === selectedReportAssessmentId
    );
    if (!targetAsm || targetAsm.status !== 'completed') {
      setReportError(
        `Reports can only be generated for completed assessments (selected status: ${formatAssessmentStatusLabel(targetAsm?.status)}).`
      );
      return;
    }
    setGeneratingFormat(format);
    setReportError('');
    setReportFeedback('');
    try {
      const created = await reportsApi.generate({
        assessment_id: selectedReportAssessmentId,
        format,
      });
      if (created.report_valid === false) {
        setReportError(
          created.warning_message ||
            'Generated record is incomplete and cannot be treated as a completed-scan report.'
        );
      } else {
        setReportFeedback(
          `${format.toUpperCase()} report ${created.report_id} generated successfully.`
        );
      }
      const refreshed = await reportsApi.list({ limit: 50 });
      setReports(refreshed.items || []);
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : 'Unable to generate report.'
      );
    } finally {
      setGeneratingFormat('');
    }
  }

  async function handleDownloadReport(report) {
    setDownloadingReportId(report.report_id);
    setReportError('');
    setReportFeedback('');
    try {
      const result = await reportsApi.download(report.report_id);
      setReportFeedback(`Downloaded ${result.filename} (${formatBytes(result.size)}).`);
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : 'Unable to download report.'
      );
    } finally {
      setDownloadingReportId('');
    }
  }

  function updateFilter(key, value) {
    setFilters((prev) => ({ ...prev, [key]: value }));
  }

  const criticalCount = findings.filter((f) => f.severity === 'Critical').length;
  const highCount = findings.filter((f) => f.severity === 'High').length;
  const availableScannersCount = scanners.filter((s) => s.available).length;
  const hasActiveFilters = Object.values(filters).some(Boolean);

  function renderScannerStatusPanel() {
    return (
      <section className={styles.panel} aria-labelledby="scanner-status-heading">
        <div className={styles.panelHeader}>
          <h2 id="scanner-status-heading" className={styles.panelTitle}>
            Security Assessment Engines
          </h2>
          {scannersLoading ? (
            <Badge variant="info">Checking…</Badge>
          ) : scannersError ? (
            <Badge variant="critical">Status Unavailable</Badge>
          ) : (
            <Badge variant="tool">
              {availableScannersCount} / {scanners.length} Available
            </Badge>
          )}
        </div>

        {scannersError ? (
          <div className={styles.emptyState}>
            <p className={styles.emptyText}>{scannersError}</p>
          </div>
        ) : scannersLoading && scanners.length === 0 ? (
          <div className={styles.emptyState}>
            <p className={styles.emptyText}>Checking engine availability…</p>
          </div>
        ) : (
          <div className={styles.scannersGrid}>
            {scanners.map((engine) => (
              <div key={engine.assessment_type} className={styles.scannerCard}>
                <div className={styles.scannerCardTop}>
                  <span className={styles.scannerName}>{engine.module_name}</span>
                  <Badge variant={engine.available ? 'tag-cyan' : 'info'}>
                    {engine.available ? 'Available' : 'Unavailable'}
                  </Badge>
                </div>
                <span className={styles.scannerType}>
                  {engine.assessment_type.replace(/_/g, ' ').toUpperCase()} · {engine.source}
                </span>
                <p className={styles.scannerReason}>{engine.reason}</p>
              </div>
            ))}
          </div>
        )}
      </section>
    );
  }

  function renderAssessmentsTable(items) {
    if (items.length === 0) {
      return (
        <div className={styles.emptyState}>
          <p className={styles.emptyTitle}>No assessments yet</p>
          <p className={styles.emptyText}>
            Submit an authorized website URL, source code archive, dependency file,
            OpenAPI spec, HTTP traffic record, or configuration file to create your
            first assessment.
          </p>
          <div className={styles.emptyAction}>
            <Button variant="primary" size="sm" to="/assessments/new">
              New Assessment
            </Button>
          </div>
        </div>
      );
    }

    return (
      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <thead>
            <tr>
              <th>Target / Reference</th>
              <th>Type</th>
              <th>Status</th>
              <th>Findings</th>
              <th>Duration</th>
              <th>Created</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => {
              const canCancel = item.status === 'queued' || item.status === 'running';
              const isConfirming = confirmCancelId === item.assessment_id;
              return (
                <tr key={item.assessment_id}>
                  <td className={`${styles.mono} ${styles.primaryText}`}>
                    <Link
                      to={`/assessments/${encodeURIComponent(item.assessment_id)}`}
                      className={styles.rowLink}
                    >
                      {item.input_reference}
                    </Link>
                  </td>
                  <td>
                    <Badge variant="tag-blue">{item.assessment_type}</Badge>
                  </td>
                  <td>
                    <Badge
                      variant={
                        item.status === 'completed'
                          ? 'tag-cyan'
                          : item.status === 'failed'
                            ? 'critical'
                            : item.status === 'cancelled'
                              ? 'info'
                              : 'tool'
                      }
                    >
                      {formatAssessmentStatusLabel(item.status)}
                    </Badge>
                  </td>
                  <td className={styles.mono}>{item.findings_count ?? 0}</td>
                  <td className={styles.mono}>{formatDuration(item.duration_ms)}</td>
                  <td className={styles.mono}>{formatDate(item.created_at)}</td>
                  <td className={styles.actionCell}>
                    <Link
                      to={`/assessments/${encodeURIComponent(item.assessment_id)}`}
                      className={styles.detailsLink}
                    >
                      Details
                    </Link>
                    {canCancel && !isConfirming && (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => setConfirmCancelId(item.assessment_id)}
                      >
                        Cancel
                      </Button>
                    )}
                    {canCancel && isConfirming && (
                      <div className={styles.inlineConfirm}>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={cancellingId === item.assessment_id}
                          onClick={() => handleConfirmCancel(item.assessment_id)}
                        >
                          {cancellingId === item.assessment_id ? 'Cancelling…' : 'Confirm'}
                        </Button>
                        <Button
                          variant="tertiary"
                          size="sm"
                          disabled={cancellingId === item.assessment_id}
                          onClick={() => setConfirmCancelId(null)}
                        >
                          Keep
                        </Button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }

  function renderFindingsTable(items, emptyMessage) {
    if (items.length === 0) {
      return (
        <div className={styles.emptyState}>
          <p className={styles.emptyTitle}>No findings found</p>
          <p className={styles.emptyText}>
            {emptyMessage ||
              'Run an assessment against a target or uploaded artifact to populate normalized findings.'}
          </p>
        </div>
      );
    }

    return (
      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <thead>
            <tr>
              <th>Vulnerability</th>
              <th>Severity</th>
              <th>Source</th>
              <th>Status</th>
              <th>Component</th>
            </tr>
          </thead>
          <tbody>
            {items.map((finding) => (
              <tr key={finding.finding_id}>
                <td className={styles.primaryText}>
                  <Link
                    to={`/findings/${encodeURIComponent(finding.finding_id)}`}
                    className={styles.rowLink}
                  >
                    {finding.title}
                  </Link>
                </td>
                <td>
                  <Badge variant={SEVERITY_BADGE_MAP[finding.severity] || 'info'}>
                    {finding.severity}
                  </Badge>
                </td>
                <td className={styles.mono}>{finding.source}</td>
                <td>
                  <Badge variant="tool">{formatFindingStatusLabel(finding.status)}</Badge>
                </td>
                <td className={`${styles.mono} ${styles.truncateCell}`}>
                  {finding.affected_component}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  function renderReportsTable(items) {
    const selectedAsm = assessments.find(
      (item) => item.assessment_id === selectedReportAssessmentId
    );
    const isSelectedEligible = Boolean(selectedAsm && selectedAsm.status === 'completed');

    return (
      <>
        <div className={styles.filtersBar}>
          <label className={styles.filterGroup}>
            <span className={styles.filterLabel}>Assessment to Export</span>
            <select
              className={styles.filterSelect}
              value={selectedReportAssessmentId}
              onChange={(e) => {
                setSelectedReportAssessmentId(e.target.value);
                setReportError('');
                setReportFeedback('');
              }}
              disabled={assessments.length === 0 || Boolean(generatingFormat)}
            >
              {assessments.length === 0 ? (
                <option value="">No assessments available</option>
              ) : (
                assessments.map((asm) => (
                  <option key={asm.assessment_id} value={asm.assessment_id}>
                    {asm.input_reference} ({asm.assessment_type} · {formatAssessmentStatusLabel(asm.status)})
                  </option>
                ))
              )}
            </select>
          </label>

          <div className={styles.reportActions}>
            <Button
              variant="primary"
              size="sm"
              disabled={!isSelectedEligible || Boolean(generatingFormat)}
              onClick={() => handleGenerateReport('pdf')}
            >
              {generatingFormat === 'pdf' ? 'Generating PDF…' : 'Generate PDF'}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={!isSelectedEligible || Boolean(generatingFormat)}
              onClick={() => handleGenerateReport('json')}
            >
              {generatingFormat === 'json' ? 'Generating JSON…' : 'Generate JSON'}
            </Button>
          </div>
        </div>

        {selectedAsm && !isSelectedEligible && (
          <div className={styles.inlineAlertError} role="status">
            Selected assessment has status{' '}
            <strong>{formatAssessmentStatusLabel(selectedAsm.status)}</strong>.
            Completed-scan reports can only be generated after a scan finishes
            with status <strong>Completed</strong>.
          </div>
        )}

        {reportError && (
          <div className={styles.inlineAlertError} role="alert">
            {reportError}
          </div>
        )}

        {reportFeedback && (
          <div className={styles.inlineAlertSuccess} role="status">
            {reportFeedback}
          </div>
        )}

        {items.length === 0 ? (
          <div className={styles.emptyState}>
            <p className={styles.emptyTitle}>No reports generated yet</p>
            <p className={styles.emptyText}>
              Select a completed assessment above and generate a PDF or JSON report
              based on stored scan results.
            </p>
          </div>
        ) : (
          <div className={styles.tableWrap}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Report ID</th>
                  <th>Assessment</th>
                  <th>Validity</th>
                  <th>Format</th>
                  <th>Summary Counts</th>
                  <th>Size</th>
                  <th>Generated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((report) => {
                  const counts = report.summary_counts || {};
                  const isDownloading = downloadingReportId === report.report_id;
                  const isValid = report.report_valid !== false;
                  return (
                    <tr key={report.report_id}>
                      <td className={`${styles.mono} ${styles.primaryText}`}>
                        {report.report_id}
                      </td>
                      <td className={styles.mono}>
                        <Link
                          to={`/assessments/${encodeURIComponent(report.assessment_id)}`}
                          className={styles.detailsLink}
                        >
                          {report.assessment_id}
                        </Link>
                      </td>
                      <td>
                        <Badge variant={isValid ? 'tag-cyan' : 'critical'}>
                          {isValid
                            ? 'Completed'
                            : `Incomplete (${formatAssessmentStatusLabel(report.assessment_status)})`}
                        </Badge>
                      </td>
                      <td>
                        <Badge variant="tool">
                          {String(report.format || '').toUpperCase()}
                        </Badge>
                      </td>
                      <td className={styles.mono}>
                        C:{counts.Critical ?? 0} H:{counts.High ?? 0} M:{counts.Medium ?? 0}{' '}
                        L:{counts.Low ?? 0} I:{counts.Informational ?? 0}
                      </td>
                      <td className={styles.mono}>
                        {formatBytes(report.file_size_bytes)}
                      </td>
                      <td className={styles.mono}>{formatDate(report.generated_at)}</td>
                      <td>
                        {isValid ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={isDownloading}
                            onClick={() => handleDownloadReport(report)}
                          >
                            {isDownloading ? 'Downloading…' : 'Download'}
                          </Button>
                        ) : (
                          <span
                            className={styles.mono}
                            title={
                              report.warning_message ||
                              'Incomplete audit record — cannot download as completed report.'
                            }
                          >
                            Blocked (Incomplete)
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </>
    );
  }

  return (
    <DashboardLayout
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      title={TAB_TITLES[activeTab] || 'Security Overview'}
    >
      <div className={styles.stack}>
        <div className={styles.notice}>
          <span>
            Live owner-scoped workspace connected to FastAPI, MongoDB, and registered
            security engines.
          </span>
          <Button variant="secondary" size="sm" onClick={loadData} disabled={loading}>
            {loading ? 'Refreshing…' : 'Refresh'}
          </Button>
        </div>

        {error && (
          <div className={styles.errorBox} role="alert">
            {error}
          </div>
        )}

        {activeTab === 'overview' && (
          <>
            <div className={styles.metricsGrid}>
              <div className={styles.metricCard}>
                <span className={styles.metricLabel}>Assessments</span>
                <span className={styles.metricValue}>{assessments.length}</span>
              </div>
              <div className={styles.metricCard}>
                <span className={styles.metricLabel}>Findings</span>
                <span className={styles.metricValue}>{findings.length}</span>
              </div>
              <div className={styles.metricCard}>
                <span className={`${styles.metricLabel} ${styles.metricLabelCritical}`}>
                  Critical
                </span>
                <span className={styles.metricValue}>{criticalCount}</span>
              </div>
              <div className={styles.metricCard}>
                <span className={`${styles.metricLabel} ${styles.metricLabelHigh}`}>
                  High
                </span>
                <span className={styles.metricValue}>{highCount}</span>
              </div>
            </div>

            {renderScannerStatusPanel()}

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Recent Assessments</h2>
                <Button
                  variant="tertiary"
                  size="sm"
                  onClick={() => setActiveTab('assessments')}
                >
                  View All
                </Button>
              </div>
              {renderAssessmentsTable(assessments.slice(0, 5))}
            </section>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Recent Findings</h2>
                <Button
                  variant="tertiary"
                  size="sm"
                  onClick={() => setActiveTab('findings')}
                >
                  View All
                </Button>
              </div>
              {renderFindingsTable(findings.slice(0, 5))}
            </section>
          </>
        )}

        {activeTab === 'assessments' && (
          <section className={styles.panel}>
            <div className={styles.panelHeader}>
              <h2 className={styles.panelTitle}>Assessment History</h2>
              <Badge variant="tool">{assessments.length} total</Badge>
            </div>
            {renderAssessmentsTable(assessments)}
          </section>
        )}

        {activeTab === 'findings' && (
          <section className={styles.panel}>
            <div className={styles.panelHeader}>
              <h2 className={styles.panelTitle}>Normalized Findings</h2>
              <Badge variant="tool">
                {findingsLoading ? 'Loading…' : `${filteredTotal} matching`}
              </Badge>
            </div>

            <div className={styles.subNotice}>
              Click any finding title to inspect full redacted evidence, references,
              remediation guidance, and update its triage status.
            </div>

            <div className={styles.filtersBar}>
              <label className={styles.filterGroup}>
                <span className={styles.filterLabel}>Assessment</span>
                <select
                  className={styles.filterSelect}
                  value={filters.assessment_id}
                  onChange={(e) => updateFilter('assessment_id', e.target.value)}
                >
                  <option value="">All assessments</option>
                  {assessments.map((asm) => (
                    <option key={asm.assessment_id} value={asm.assessment_id}>
                      {asm.input_reference} ({asm.assessment_type})
                    </option>
                  ))}
                </select>
              </label>

              <label className={styles.filterGroup}>
                <span className={styles.filterLabel}>Severity</span>
                <select
                  className={styles.filterSelect}
                  value={filters.severity}
                  onChange={(e) => updateFilter('severity', e.target.value)}
                >
                  <option value="">All severities</option>
                  {SEVERITY_OPTIONS.map((sev) => (
                    <option key={sev} value={sev}>
                      {sev}
                    </option>
                  ))}
                </select>
              </label>

              <label className={styles.filterGroup}>
                <span className={styles.filterLabel}>Scanner / Source</span>
                <select
                  className={styles.filterSelect}
                  value={filters.source}
                  onChange={(e) => updateFilter('source', e.target.value)}
                >
                  <option value="">All sources</option>
                  {SCANNER_SOURCE_OPTIONS.map((src) => (
                    <option key={src} value={src}>
                      {src}
                    </option>
                  ))}
                </select>
              </label>

              <label className={styles.filterGroup}>
                <span className={styles.filterLabel}>Status</span>
                <select
                  className={styles.filterSelect}
                  value={filters.status}
                  onChange={(e) => updateFilter('status', e.target.value)}
                >
                  <option value="">All statuses</option>
                  {FINDING_STATUS_OPTIONS.map((st) => (
                    <option key={st} value={st}>
                      {formatFindingStatusLabel(st)}
                    </option>
                  ))}
                </select>
              </label>

              {hasActiveFilters && (
                <div className={styles.filterReset}>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setFilters(EMPTY_FILTERS)}
                  >
                    Clear Filters
                  </Button>
                </div>
              )}
            </div>

            {renderFindingsTable(
              filteredFindings,
              hasActiveFilters
                ? 'No findings match the selected filters.'
                : 'Run an assessment to populate normalized findings.'
            )}
          </section>
        )}

        {activeTab === 'reports' && (
          <section className={styles.panel}>
            <div className={styles.panelHeader}>
              <h2 className={styles.panelTitle}>Security Reports</h2>
              <Badge variant="tool">{reports.length} generated</Badge>
            </div>
            {renderReportsTable(reports)}
          </section>
        )}
      </div>
    </DashboardLayout>
  );
}
