import { ABOUT_CONTENT } from '../../data/landingData.js';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './AboutSection.module.css';

/**
 * About WebSentry section matching Figma node 1:265 ("Section - 6. ABOUT SECTION").
 * Left column explains the unified platform vision; right column renders the
 * converging layers hub diagram anchored around "WebSentry Core".
 */
export default function AboutSection() {
  return (
    <section
      id={ABOUT_CONTENT.id}
      className="ws-section ws-section--base"
      aria-labelledby="about-heading"
    >
      <div className="ws-container">
        <div className={styles.grid}>
          <div className={styles.copyCol}>
            <SectionHeader
              eyebrow={ABOUT_CONTENT.eyebrow}
              titleLines={ABOUT_CONTENT.titleLines}
              headingId="about-heading"
            />

            {ABOUT_CONTENT.paragraphs.map((text) => (
              <p key={text.slice(0, 24)} className={styles.paragraph}>
                {text}
              </p>
            ))}

            <blockquote className={styles.callout}>
              {ABOUT_CONTENT.callout}
            </blockquote>
          </div>

          <div className={styles.visualCol}>
            <div
              className={styles.diagramCard}
              aria-label="WebSentry Core converging assessment layers diagram"
            >
              <ul className={styles.nodeRow}>
                {ABOUT_CONTENT.diagramTopNodes.map((node) => (
                  <li key={node.id} className={styles.nodeTile}>
                    <img
                      src={node.icon}
                      alt=""
                      width={20}
                      height={20}
                      aria-hidden="true"
                    />
                    <span className={styles.nodeLabel}>{node.label}</span>
                  </li>
                ))}
              </ul>

              <div className={styles.hubRow}>
                <div className={styles.hubDivider} aria-hidden="true" />
                <div className={styles.coreCard}>
                  <img
                    src={ABOUT_CONTENT.diagramCore.icon}
                    alt=""
                    width={32}
                    height={32}
                    aria-hidden="true"
                  />
                  <div className={styles.coreText}>
                    <span className={styles.coreTitle}>
                      {ABOUT_CONTENT.diagramCore.title}
                    </span>
                    <span className={styles.coreSubtitle}>
                      {ABOUT_CONTENT.diagramCore.subtitle}
                    </span>
                  </div>
                </div>
              </div>

              <ul className={styles.nodeRow}>
                {ABOUT_CONTENT.diagramBottomNodes.map((node) => (
                  <li key={node.id} className={styles.nodeTile}>
                    <img
                      src={node.icon}
                      alt=""
                      width={20}
                      height={20}
                      aria-hidden="true"
                    />
                    <span className={styles.nodeLabel}>{node.label}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
