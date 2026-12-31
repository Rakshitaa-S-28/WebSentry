import { useState } from 'react';
import {
  FAQ_PLACEHOLDER_ANSWER,
  FAQ_SECTION,
  SHARED_ICONS,
} from '../../data/landingData.js';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './FaqSection.module.css';

/**
 * Accessible FAQ accordion matching Figma node 1:957 ("Section - 13. FAQ SECTION").
 * Item 1 starts open with exact Figma text; items 2-8 start collapsed and display
 * the approved placeholder note when expanded (no invented answers).
 */
export default function FaqSection() {
  const [openIds, setOpenIds] = useState(() =>
    FAQ_SECTION.items.filter((item) => item.defaultOpen).map((item) => item.id)
  );

  function toggleItem(id) {
    setOpenIds((prev) =>
      prev.includes(id) ? prev.filter((itemId) => itemId !== id) : [...prev, id]
    );
  }

  return (
    <section
      id={FAQ_SECTION.id}
      className="ws-section ws-section--surface"
      aria-labelledby="faq-heading"
    >
      <div className={`ws-container ws-container--narrow ${styles.layout}`}>
        <SectionHeader
          eyebrow={FAQ_SECTION.eyebrow}
          title={FAQ_SECTION.title}
          align="center"
          compact
          headingId="faq-heading"
        />

        <div className={styles.accordion}>
          {FAQ_SECTION.items.map((item) => {
            const isOpen = openIds.includes(item.id);
            const triggerId = `faq-trigger-${item.id}`;
            const panelId = `faq-panel-${item.id}`;

            return (
              <div
                key={item.id}
                className={`${styles.item} ${isOpen ? styles.itemOpen : ''}`}
              >
                <h3 className={styles.heading}>
                  <button
                    id={triggerId}
                    type="button"
                    className={styles.trigger}
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    onClick={() => toggleItem(item.id)}
                  >
                    <span className={styles.triggerText}>{item.question}</span>
                    <img
                      src={SHARED_ICONS.faqChevronClosed}
                      alt=""
                      width={20}
                      height={20}
                      className={`${styles.chevron} ${
                        isOpen ? styles.chevronOpen : ''
                      }`}
                      aria-hidden="true"
                    />
                  </button>
                </h3>

                <div
                  id={panelId}
                  role="region"
                  aria-labelledby={triggerId}
                  aria-hidden={!isOpen}
                  className={`${styles.panel} ${isOpen ? styles.panelOpen : ''}`}
                >
                  <div className={styles.panelInner}>
                    <p
                      className={`${styles.answer} ${
                        item.isPlaceholder ? styles.placeholderAnswer : ''
                      }`}
                    >
                      {item.isPlaceholder ? FAQ_PLACEHOLDER_ANSWER : item.answer}
                    </p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
