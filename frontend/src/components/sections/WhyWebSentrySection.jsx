import { WHY_WEBSENTRY_SECTION } from '../../data/landingData.js';
import IconBox from '../ui/IconBox.jsx';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './WhyWebSentrySection.module.css';

/**
 * Why WebSentry section matching Figma node 1:818
 * ("Section - 11. WHY WEBSENTRY SECTION").
 */
export default function WhyWebSentrySection() {
  return (
    <section
      id={WHY_WEBSENTRY_SECTION.id}
      className="ws-section ws-section--surface"
      aria-labelledby="why-websentry-heading"
    >
      <div className={`ws-container ${styles.layout}`}>
        <SectionHeader
          eyebrow={WHY_WEBSENTRY_SECTION.eyebrow}
          title={WHY_WEBSENTRY_SECTION.title}
          subtitle={WHY_WEBSENTRY_SECTION.subtitle}
          headingId="why-websentry-heading"
        />

        <div className={styles.grid}>
          {WHY_WEBSENTRY_SECTION.cards.map((card) => (
            <article key={card.id} className={styles.card}>
              <IconBox
                src={card.icon}
                iconSize={20}
                size="sm"
                surface="surface"
              />
              <h3 className={styles.cardTitle}>{card.title}</h3>
              <p className={styles.cardDescription}>{card.description}</p>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
