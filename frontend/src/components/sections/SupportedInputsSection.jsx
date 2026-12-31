import { SHARED_ICONS, SUPPORTED_INPUTS_SECTION } from '../../data/landingData.js';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './SupportedInputsSection.module.css';

function InputSnippet({ card }) {
  if (card.snippetType === 'inline-icon') {
    return (
      <div className={`${styles.snippetBox} ${styles.inlineSnippet}`}>
        <img
          src={card.snippetIcon}
          alt=""
          width={14}
          height={14}
          className={styles.snippetIcon}
          aria-hidden="true"
        />
        <code>{card.snippetLines[0]}</code>
      </div>
    );
  }

  if (card.snippetType === 'split-badge') {
    return (
      <div className={`${styles.snippetBox} ${styles.splitSnippet}`}>
        <span className={styles.splitLeft}>
          <img
            src={card.snippetIcon}
            alt=""
            width={14}
            height={14}
            className={styles.snippetIcon}
            aria-hidden="true"
          />
          <code>{card.snippetLines[0]}</code>
        </span>
        <span className={styles.splitBadge}>{card.snippetBadge}</span>
      </div>
    );
  }

  const firstToneClass =
    card.snippetFirstLineTone === 'cyan' ? styles.lineCyan : styles.lineBlue;

  return (
    <div className={`${styles.snippetBox} ${styles.codeLines}`}>
      {card.snippetLines.map((line, index) => {
        const lineClass =
          index === 0
            ? firstToneClass
            : `${styles.lineSecondary} ${
                card.snippetIndentSecondLine ? styles.lineIndented : ''
              }`;
        return (
          <code key={line} className={lineClass}>
            {line}
          </code>
        );
      })}
    </div>
  );
}

/**
 * Supported Inputs section matching Figma node 1:460
 * ("Section - 8. SUPPORTED INPUTS SECTION").
 * Renders all six assessment input cards with illustrative snippet previews.
 */
export default function SupportedInputsSection() {
  return (
    <section
      id={SUPPORTED_INPUTS_SECTION.id}
      className="ws-section ws-section--base"
      aria-labelledby="supported-inputs-heading"
    >
      <div className={`ws-container ${styles.layout}`}>
        <div className={styles.headerRow}>
          <SectionHeader
            eyebrow={SUPPORTED_INPUTS_SECTION.eyebrow}
            title={SUPPORTED_INPUTS_SECTION.title}
            subtitle={SUPPORTED_INPUTS_SECTION.subtitle}
            headingId="supported-inputs-heading"
          />

          <a
            href={SUPPORTED_INPUTS_SECTION.actionLink.href}
            className={styles.actionLink}
          >
            <span>{SUPPORTED_INPUTS_SECTION.actionLink.label}</span>
            <img
              src={SHARED_ICONS.arrowRightCyan}
              alt=""
              width={16}
              height={16}
              className={styles.actionIcon}
              aria-hidden="true"
            />
          </a>
        </div>

        <div className={styles.grid}>
          {SUPPORTED_INPUTS_SECTION.cards.map((card) => (
            <article key={card.id} className={styles.card}>
              <div className={styles.cardTop}>
                <div className={styles.cardTitleRow}>
                  <img
                    src={card.icon}
                    alt=""
                    width={20}
                    height={20}
                    className={styles.snippetIcon}
                    aria-hidden="true"
                  />
                  <h3 className={styles.cardTitle}>{card.title}</h3>
                </div>
                <p className={styles.cardDescription}>{card.description}</p>
              </div>

              <InputSnippet card={card} />
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
