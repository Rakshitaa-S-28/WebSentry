import { HERO_DASHBOARD } from '../../data/landingData.js';
import Badge from '../ui/Badge.jsx';
import styles from './HeroDashboardPreview.module.css';

const BAR_TONE_CLASS = {
  critical: styles.toneCritical,
  high: styles.toneHigh,
  medium: styles.toneMedium,
  low: styles.toneLow,
};

const STATUS_TONE_CLASS = {
  cyan: styles.statusCyan,
  'soft-blue': styles.statusSoftBlue,
  muted: styles.statusMuted,
};

const ACTIVITY_TONE_CLASS = {
  blue: styles.activityBlue,
  cyan: styles.activityCyan,
  muted: styles.activityMuted,
};

/**
 * Static illustrative product dashboard preview displayed in the Hero section.
 * Matches Figma node 1:60 ("Right Column: Realistic Product Dashboard Mockup").
 */
export default function HeroDashboardPreview() {
  const totalCount = HERO_DASHBOARD.distribution.reduce(
    (sum, item) => sum + item.count,
    0
  );

  return (
    <div
      id={HERO_DASHBOARD.id}
      className={styles.window}
      aria-label="Illustrative WebSentry dashboard preview"
    >
      {/* Window Top Bar */}
      <div className={styles.topBar}>
        <div className={styles.topBarLeft}>
          <span className={styles.dot} aria-hidden="true" />
          <span className={styles.dot} aria-hidden="true" />
          <span className={styles.dot} aria-hidden="true" />
          <span className={styles.windowPath}>{HERO_DASHBOARD.windowPath}</span>
        </div>
        <Badge variant="tool">{HERO_DASHBOARD.previewBadge}</Badge>
      </div>

      {/* Dashboard Body */}
      <div className={styles.body}>
        <aside className={styles.sidebar} aria-label="Preview workspace navigation">
          <ul className={styles.sidebarNav}>
            {HERO_DASHBOARD.sidebarItems.map((item) => (
              <li
                key={item.id}
                className={`${styles.sidebarItem} ${
                  item.active ? styles.sidebarItemActive : ''
                }`}
              >
                <img
                  src={item.icon}
                  alt=""
                  width={16}
                  height={16}
                  aria-hidden="true"
                />
                <span>{item.label}</span>
              </li>
            ))}
          </ul>

          <div className={styles.envBlock}>
            <span className={styles.envLabel}>
              {HERO_DASHBOARD.environmentLabel}
            </span>
            <span className={styles.envValue}>
              {HERO_DASHBOARD.environmentValue}
            </span>
          </div>
        </aside>

        <div className={styles.main}>
          <div className={styles.overviewHeader}>
            <div>
              <h3 className={styles.overviewTitle}>{HERO_DASHBOARD.heading}</h3>
              <p className={styles.overviewSubtitle}>
                {HERO_DASHBOARD.subtitle}
              </p>
            </div>
            <Badge variant="tool" className={styles.modulesBadge}>
              {HERO_DASHBOARD.statusBadge}
            </Badge>
          </div>

          <div className={styles.metricsGrid}>
            {HERO_DASHBOARD.metrics.map((metric) => {
              const labelClass =
                metric.tone === 'critical'
                  ? `${styles.metricLabel} ${styles.metricLabelCritical}`
                  : metric.tone === 'high'
                    ? `${styles.metricLabel} ${styles.metricLabelHigh}`
                    : styles.metricLabel;
              return (
                <div key={metric.id} className={styles.metricCard}>
                  <span className={labelClass}>{metric.label}</span>
                  <span className={styles.metricValue}>{metric.value}</span>
                </div>
              );
            })}
          </div>

          <div className={styles.distributionCard}>
            <div className={styles.cardHeaderRow}>
              <span className={styles.cardTitle}>
                {HERO_DASHBOARD.distributionTitle}
              </span>
              <span className={styles.monoMeta}>
                {HERO_DASHBOARD.distributionTotal}
              </span>
            </div>

            <div className={styles.barTrack} aria-hidden="true">
              {HERO_DASHBOARD.distribution.map((item) => (
                <span
                  key={item.id}
                  className={`${styles.barSegment} ${BAR_TONE_CLASS[item.tone]}`}
                  style={{ width: `${(item.count / totalCount) * 100}%` }}
                />
              ))}
            </div>

            <ul className={styles.legend}>
              {HERO_DASHBOARD.distribution.map((item) => (
                <li key={item.id} className={styles.legendItem}>
                  <span
                    className={`${styles.legendDot} ${BAR_TONE_CLASS[item.tone]}`}
                    aria-hidden="true"
                  />
                  <span>{item.label}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className={styles.bottomGrid}>
            <div className={styles.panelCard}>
              <span className={styles.cardTitle}>
                {HERO_DASHBOARD.recentAssessmentsTitle}
              </span>
              <ul className={styles.assessmentList}>
                {HERO_DASHBOARD.recentAssessments.map((entry) => (
                  <li key={entry.target} className={styles.assessmentRow}>
                    <span className={styles.assessmentTarget}>
                      {entry.target}
                    </span>
                    <span
                      className={`${styles.assessmentStatus} ${
                        STATUS_TONE_CLASS[entry.tone]
                      }`}
                    >
                      {entry.status}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className={styles.panelCard}>
              <span className={styles.cardTitle}>
                {HERO_DASHBOARD.activityTitle}
              </span>
              <ul className={styles.activityList}>
                {HERO_DASHBOARD.activityItems.map((item) => (
                  <li key={item.text} className={styles.activityRow}>
                    <span
                      className={`${styles.activityDot} ${
                        ACTIVITY_TONE_CLASS[item.tone]
                      }`}
                      aria-hidden="true"
                    />
                    <span className={styles.activityText}>{item.text}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
