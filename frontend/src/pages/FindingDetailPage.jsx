import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { findingsApi } from '../services/api.js';
import DashboardLayout from '../layouts/DashboardLayout.jsx';
import Badge from '../components/ui/Badge.jsx';
import Button from '../components/ui/Button.jsx';
import {
  FINDING_STATUS_OPTIONS,
  SEVERITY_BADGE_MAP,
  extractFindingReferences,
  formatDate,
  formatFindingStatusLabel,
  parseSafeReferenceLink,
} from '../utils/formatters.js';
import styles from './FindingDetailPage.module.css';

const CONFIRM_REQUIRED_STATUSES = new Set([
  'false_positive',
  'accepted_risk',
  'resolved',
]);

/**
 * Finding detail page displaying read-only redacted evidence, extracted
 * references, remediation guidance, and owner-scoped triage status controls.
 */
export default function FindingDetailPage() {
  const { findingId } = useParams();
  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [nextStatus, setNextStatus] = useState('open');
  const [triageNote, setTriageNote] = useState('');
  const [confirmingUpdate, setConfirmingUpdate] = useState(false);
  const [savingTriage, setSavingTriage] = useState(false);
  const [triageError, setTriageError] = useState('');
  const [triageSuccess, setTriageSuccess] = useState('');

  const loadFinding = useCallback(async () => {
    if (!findingId) return;
    setLoading(true);
    setError('');
    try {
      const data = await findingsApi.getById(findingId);
      setFinding(data);
      setNextStatus(data.status || 'open');
      setTriageNote(data.triage_note || '');
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load finding details.'
      );
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  useEffect(() => {
    loadFinding();
  }, [loadFinding]);

  async function submitTriageUpdate() {
    if (!finding) return;
    setSavingTriage(true);
    setTriageError('');
    setTriageSuccess('');
    try {
      const payload = { status: nextStatus };
      const trimmedNote = triageNote.trim();
      if (trimmedNote) {
        payload.note = trimmedNote;
      }
      const updated = await findingsApi.updateStatus(finding.finding_id, payload);
      // PATCH intentionally does not recompute educational explanations, so keep
      // the explanation loaded from GET /api/findings/{id} when absent in PATCH.
      setFinding((prev) => ({
        ...updated,
        explanation: updated.explanation ?? prev?.explanation ?? null,
      }));
      setNextStatus(updated.status);
      setTriageNote(updated.triage_note || '');
      setConfirmingUpdate(false);
      setTriageSuccess(
        `Triage status updated to ${formatFindingStatusLabel(updated.status)}.`
      );
    } catch (err) {
      setTriageError(
        err instanceof Error ? err.message : 'Unable to update finding status.'
      );
      setConfirmingUpdate(false);
    } finally {
      setSavingTriage(false);
    }
  }

  function handleTriageSubmit(event) {
    event.preventDefault();
    setTriageError('');
    setTriageSuccess('');
    if (!finding) return;
    const statusChanged = nextStatus !== finding.status;
    if (statusChanged && CONFIRM_REQUIRED_STATUSES.has(nextStatus)) {
      setConfirmingUpdate(true);
      return;
    }
    submitTriageUpdate();
  }

  const refs = finding ? extractFindingReferences(finding) : null;
  const allRefTags = refs
    ? [...refs.cves, ...refs.ghsas, ...refs.cwes, ...refs.wascs]
    : [];
  const explanation = finding?.explanation;
  const hasExplanation = explanation?.explanation_available === true;
  const explanationRefs =
    hasExplanation && Array.isArray(explanation.references)
      ? explanation.references.map(parseSafeReferenceLink).filter((item) => item.label)
      : [];
  const explanationSections = hasExplanation
    ? [
        { key: 'summary', title: 'Explanation', text: explanation.summary },
        {
          key: 'why_it_matters',
          title: 'Why It Matters',
          text: explanation.why_it_matters,
        },
        {
          key: 'potential_impact',
          title: 'Potential Impact',
          text: explanation.potential_impact,
        },
        {
          key: 'recommended_remediation',
          title: 'Recommended Remediation',
          text: explanation.recommended_remediation,
        },
      ].filter((section) => typeof section.text === 'string' && section.text.trim())
    : [];

  return (
    <DashboardLayout activeTab="findings" title="Finding Details">
      <div className={styles.stack}>
        <div className={styles.topActions}>
          <Button variant="secondary" size="sm" to="/dashboard?tab=findings">
            Back to Findings
          </Button>
          {finding?.assessment_id && (
            <Button
              variant="secondary"
              size="sm"
              to={`/assessments/${encodeURIComponent(finding.assessment_id)}`}
            >
              View Assessment
            </Button>
          )}
        </div>

        {error && (
          <div className={styles.errorBox} role="alert">
            {error}
          </div>
        )}

        {loading && !finding && (
          <div className={styles.panel}>
            <div className={styles.emptyState}>Loading finding details…</div>
          </div>
        )}

        {finding && (
          <>
            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>{finding.title}</h2>
                <div className={styles.badgeRow}>
                  <Badge variant={SEVERITY_BADGE_MAP[finding.severity] || 'info'}>
                    {finding.severity}
                  </Badge>
                  <Badge variant="tool">
                    {formatFindingStatusLabel(finding.status)}
                  </Badge>
                </div>
              </div>

              <dl className={styles.metaGrid}>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Finding ID</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {finding.finding_id}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Scanner / Source</dt>
                  <dd className={styles.metaValue}>{finding.source}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Category</dt>
                  <dd className={styles.metaValue}>{finding.category || '—'}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Assessment</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    <Link
                      to={`/assessments/${encodeURIComponent(finding.assessment_id)}`}
                      className={styles.link}
                    >
                      {finding.assessment_id}
                    </Link>
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Detected At</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {formatDate(finding.detected_at)}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Last Updated</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {finding.updated_at ? formatDate(finding.updated_at) : '—'}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt className={styles.metaLabel}>Affected Asset / File</dt>
                  <dd className={`${styles.metaValue} ${styles.mono}`}>
                    {finding.affected_component || '—'}
                  </dd>
                </div>
              </dl>

              {allRefTags.length > 0 && (
                <div className={styles.refsBar}>
                  <span className={styles.metaLabel}>References</span>
                  <div className={styles.refTags}>
                    {allRefTags.map((ref) => (
                      <Badge key={ref} variant="tag-blue">
                        {ref}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}
            </section>

            <section className={styles.panel} aria-labelledby="triage-heading">
              <div className={styles.panelHeader}>
                <h2 id="triage-heading" className={styles.panelTitle}>
                  Finding Triage
                </h2>
                <Badge variant="tool">
                  Current: {formatFindingStatusLabel(finding.status)}
                </Badge>
              </div>
              <form className={styles.triageForm} onSubmit={handleTriageSubmit}>
                <div className={styles.triageRow}>
                  <label className={styles.fieldGroup}>
                    <span className={styles.metaLabel}>New Status</span>
                    <select
                      className={styles.select}
                      value={nextStatus}
                      disabled={savingTriage}
                      onChange={(e) => {
                        setNextStatus(e.target.value);
                        setConfirmingUpdate(false);
                        setTriageError('');
                        setTriageSuccess('');
                      }}
                    >
                      {FINDING_STATUS_OPTIONS.map((st) => (
                        <option key={st} value={st}>
                          {formatFindingStatusLabel(st)}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className={`${styles.fieldGroup} ${styles.noteGroup}`}>
                    <span className={styles.metaLabel}>Triage Note (Optional)</span>
                    <textarea
                      className={styles.textarea}
                      rows={2}
                      maxLength={500}
                      placeholder="Add context for this triage decision (secrets are automatically redacted)."
                      value={triageNote}
                      disabled={savingTriage}
                      onChange={(e) => setTriageNote(e.target.value)}
                    />
                  </label>
                </div>

                {triageError && (
                  <div className={styles.errorBox} role="alert">
                    {triageError}
                  </div>
                )}

                {triageSuccess && (
                  <div className={styles.successBox} role="status">
                    {triageSuccess}
                  </div>
                )}

                {confirmingUpdate ? (
                  <div className={styles.confirmBar}>
                    <span className={styles.confirmText}>
                      Confirm changing status from{' '}
                      <strong>{formatFindingStatusLabel(finding.status)}</strong> to{' '}
                      <strong>{formatFindingStatusLabel(nextStatus)}</strong>?
                    </span>
                    <div className={styles.confirmButtons}>
                      <Button
                        type="button"
                        variant="primary"
                        size="sm"
                        disabled={savingTriage}
                        onClick={submitTriageUpdate}
                      >
                        {savingTriage ? 'Saving…' : 'Confirm Update'}
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        disabled={savingTriage}
                        onClick={() => setConfirmingUpdate(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <div className={styles.triageActions}>
                    <Button
                      type="submit"
                      variant="primary"
                      size="sm"
                      disabled={savingTriage}
                    >
                      {savingTriage ? 'Updating…' : 'Update Status'}
                    </Button>
                    <span className={styles.muted}>
                      Original scanner evidence, severity, and detection metadata remain
                      read-only.
                    </span>
                  </div>
                )}
              </form>
            </section>

            <section
              className={`${styles.panel} ${styles.explanationPanel}`}
              aria-labelledby="understanding-heading"
            >
              <div className={styles.panelHeader}>
                <h2 id="understanding-heading" className={styles.panelTitle}>
                  Understanding This Finding
                </h2>
                <Badge variant="tag-blue">Educational Context</Badge>
              </div>
              <div className={styles.bodyBlock}>
                {hasExplanation &&
                (explanationSections.length > 0 || explanationRefs.length > 0) ? (
                  <div className={styles.explanationBody}>
                    <p className={styles.explanationNote}>
                      Plain-language guidance provided separately from the original
                      scanner output below.
                    </p>
                    {explanationSections.map((section) => (
                      <div key={section.key} className={styles.explanationSection}>
                        <h3 className={styles.explanationSubtitle}>
                          {section.title}
                        </h3>
                        <p className={styles.prose}>{section.text}</p>
                      </div>
                    ))}
                    {explanationRefs.length > 0 && (
                      <div className={styles.explanationSection}>
                        <h3 className={styles.explanationSubtitle}>References</h3>
                        <ul className={styles.explanationRefList}>
                          {explanationRefs.map((item, idx) => (
                            <li
                              key={`${item.url || item.label}-${idx}`}
                              className={styles.explanationRefItem}
                            >
                              {item.url ? (
                                <a
                                  href={item.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className={styles.explanationRefLink}
                                >
                                  {item.label}
                                  <span className={styles.externalHint} aria-hidden="true">
                                    {' '}
                                    ↗
                                  </span>
                                  <span className={styles.srOnly}>
                                    {' '}
                                    (opens in a new tab)
                                  </span>
                                </a>
                              ) : (
                                <span className={styles.explanationRefText}>
                                  {item.label}
                                </span>
                              )}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                ) : (
                  <p className={styles.muted}>
                    A detailed explanation is not currently available for this finding.
                  </p>
                )}
              </div>
            </section>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Description</h2>
              </div>
              <div className={styles.bodyBlock}>
                <p className={styles.prose}>
                  {finding.description || 'No description provided.'}
                </p>
              </div>
            </section>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Evidence (Redacted)</h2>
              </div>
              <div className={styles.bodyBlock}>
                {finding.evidence ? (
                  <pre className={styles.evidencePre}>{finding.evidence}</pre>
                ) : (
                  <p className={styles.muted}>
                    No evidence excerpt was supplied for this finding.
                  </p>
                )}
              </div>
            </section>

            <section className={styles.panel}>
              <div className={styles.panelHeader}>
                <h2 className={styles.panelTitle}>Remediation Guidance</h2>
              </div>
              <div className={styles.bodyBlock}>
                <p className={styles.prose}>
                  {finding.remediation ||
                    'No automated remediation guidance was supplied by this scanner.'}
                </p>
              </div>
            </section>
          </>
        )}
      </div>
    </DashboardLayout>
  );
}
