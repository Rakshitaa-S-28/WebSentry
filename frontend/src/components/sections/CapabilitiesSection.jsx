import { CAPABILITIES_SECTION } from '../../data/landingData.js';
import Badge from '../ui/Badge.jsx';
import IconBox from '../ui/IconBox.jsx';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './CapabilitiesSection.module.css';

/**
 * Security Capabilities section matching Figma node 1:333
 * ("Section - 7. SECURITY CAPABILITIES SECTION").
 * Renders all six modular assessment capability cards in a 3x2 grid.
 */
export default function CapabilitiesSection() {
  return (
    <section
      id={CAPABILITIES_SECTION.id}
      className="ws-section ws-section--surface"
      aria-labelledby="capabilities-heading"
    >
      <div className={`ws-container ${styles.layout}`}>
        <SectionHeader
          eyebrow={CAPABILITIES_SECTION.eyebrow}
          titleLines={CAPABILITIES_SECTION.titleLines}
          subtitle={CAPABILITIES_SECTION.subtitle}
          headingId="capabilities-heading"
        />

        <div className={styles.grid}>
          {CAPABILITIES_SECTION.cards.map((card) => (
            <article key={card.number} className={styles.card}>
              <div className={styles.cardBody}>
                <div className={styles.cardHeader}>
                  <IconBox
                    src={card.icon}
                    iconSize={20}
                    size="sm"
                    surface="surface"
                  />
                  <span className={styles.cardNumber}>{card.number}</span>
                </div>

                <div className={styles.cardText}>
                  <h3 className={styles.cardTitle}>{card.title}</h3>
                  <p className={styles.cardDescription}>{card.description}</p>
                </div>
              </div>

              <footer className={styles.cardFooter}>
                {card.tags.map((tag) => (
                  <Badge key={tag.label} variant={tag.variant}>
                    {tag.label}
                  </Badge>
                ))}
              </footer>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
