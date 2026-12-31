import { FINDINGS_SECTION } from '../../data/landingData.js';
import Badge from '../ui/Badge.jsx';
import styles from './FindingsTablePreview.module.css';

const COUNT_TONE_CLASS = {
  critical: styles.toneCritical,
  high: styles.toneHigh,
  medium: styles.toneMedium,
  low: styles.toneLow,
  info: styles.toneInfo,
};

/**
 * Illustrative centralized vulnerability findings table matching Figma node 1:724.
 */
export default function FindingsTablePreview() {
  const { preview } = FINDINGS_SECTION;

  return (
    <div
      className={styles.card}
      aria-label="Illustrative centralized vulnerability findings table"
    >
      <div className={styles.header}>
        <div className={styles.titleGroup}>
          <h3 className={styles.title}>{preview.title}</h3>
          <p className={styles.subtitle}>{preview.subtitle}</p>
        </div>

        <div className={styles.pills}>
          {preview.filterPills.map((pill) => (
            <Badge
              key={pill.label}
              variant={pill.variant}
              className={styles.pill}
            >
              {pill.label}
            </Badge>
          ))}
        </div>
      </div>

      <div className={styles.tableWrap}>
        <table className={styles.table}>
          <thead>
            <tr>
              {preview.columns.map((column) => (
                <th key={column} scope="col">
                  {column}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {preview.rows.map((row) => (
              <tr key={`${row.vulnerability}-${row.component}`}>
                <td className={styles.vulnCell}>{row.vulnerability}</td>
                <td>
                  <Badge variant={row.severityVariant}>{row.severity}</Badge>
                </td>
                <td className={styles.sourceCell}>{row.source}</td>
                <td className={styles.componentCell}>{row.component}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className={styles.footer}>
        <div className={styles.footerTop}>
          <span className={styles.footerTitle}>{preview.footerTitle}</span>
          <span className={styles.footerNote}>{preview.footerNote}</span>
        </div>

        <div className={styles.countGrid}>
          {preview.counts.map((item) => (
            <div key={item.label} className={styles.countCard}>
              <span
                className={`${styles.countValue} ${COUNT_TONE_CLASS[item.tone]}`}
              >
                {item.value}
              </span>
              <span className={styles.countLabel}>{item.label}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
