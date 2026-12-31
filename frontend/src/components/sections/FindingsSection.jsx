import { FINDINGS_SECTION, SHARED_ICONS } from '../../data/landingData.js';
import SectionHeader from '../ui/SectionHeader.jsx';
import FindingsTablePreview from './FindingsTablePreview.jsx';
import styles from './FindingsSection.module.css';

/**
 * Centralized Security Findings section matching Figma node 1:678
 * ("Section - 10. CENTRALIZED SECURITY FINDINGS SECTION").
 */
export default function FindingsSection() {
  return (
    <section
      id={FINDINGS_SECTION.id}
      className="ws-section ws-section--base"
      aria-labelledby="findings-heading"
    >
      <div className="ws-container">
        <div className={styles.grid}>
          <div className={styles.copyCol}>
            <SectionHeader
              eyebrow={FINDINGS_SECTION.eyebrow}
              titleLines={FINDINGS_SECTION.titleLines}
              headingId="findings-heading"
            />

            <p className={styles.description}>{FINDINGS_SECTION.description}</p>

            <ul className={styles.highlights}>
              {FINDINGS_SECTION.highlights.map((item) => (
                <li key={item} className={styles.highlightItem}>
                  <img
                    src={SHARED_ICONS.checkCircle}
                    alt=""
                    width={16}
                    height={16}
                    className={styles.checkIcon}
                    aria-hidden="true"
                  />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className={styles.previewCol}>
            <FindingsTablePreview />
          </div>
        </div>
      </div>
    </section>
  );
}
