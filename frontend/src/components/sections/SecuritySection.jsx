import { SECURITY_SECTION } from '../../data/landingData.js';
import IconBox from '../ui/IconBox.jsx';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './SecuritySection.module.css';

/**
 * Security & Responsible Testing section matching Figma node 1:869
 * ("Section - 12. SECURITY AND RESPONSIBLE TESTING SECTION").
 */
export default function SecuritySection() {
  return (
    <section
      id={SECURITY_SECTION.id}
      className="ws-section ws-section--base"
      aria-labelledby="security-heading"
    >
      <div className="ws-container">
        <div className={styles.grid}>
          <div className={styles.copyCol}>
            <IconBox
              src={SECURITY_SECTION.heroIcon}
              iconSize={36}
              size="xl"
              surface="elevated"
              className={styles.shieldBadge}
            />

            <SectionHeader
              eyebrow={SECURITY_SECTION.eyebrow}
              titleLines={SECURITY_SECTION.titleLines}
              headingId="security-heading"
            />

            <p className={styles.description}>{SECURITY_SECTION.description}</p>

            <blockquote className={styles.callout}>
              {SECURITY_SECTION.callout}
            </blockquote>
          </div>

          <div className={styles.cardsCol}>
            {SECURITY_SECTION.safeguards.map((item) => (
              <article
                key={item.id}
                className={`${styles.card} ${
                  item.fullWidth ? styles.fullWidth : ''
                }`}
              >
                <div className={styles.iconWrap}>
                  <img
                    src={item.icon}
                    alt=""
                    width={20}
                    height={20}
                    aria-hidden="true"
                  />
                </div>
                <div className={styles.cardText}>
                  <h3 className={styles.cardTitle}>{item.title}</h3>
                  <p className={styles.cardDescription}>{item.description}</p>
                </div>
              </article>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
