import { FINAL_CTA, SHARED_ICONS } from '../../data/landingData.js';
import { useAuth } from '../../context/AuthContext.jsx';
import Button from '../ui/Button.jsx';
import IconBox from '../ui/IconBox.jsx';
import styles from './FinalCtaSection.module.css';

/**
 * Final Call-to-Action section matching Figma node 1:1015
 * ("Section - 14. FINAL CALL-TO-ACTION SECTION").
 */
export default function FinalCtaSection() {
  const { isAuthenticated } = useAuth();

  return (
    <section
      id={FINAL_CTA.id}
      className={`ws-section ${styles.band}`}
      aria-labelledby="final-cta-heading"
    >
      <div className={`ws-container ws-container--narrow ${styles.content}`}>
        <IconBox
          src={FINAL_CTA.icon}
          iconSize={24}
          size="lg"
          surface="elevated"
        />

        <h2 id="final-cta-heading" className={styles.title}>
          {FINAL_CTA.titleLines.map((line, index) => (
            <span key={line}>
              {line}
              {index < FINAL_CTA.titleLines.length - 1 && <br />}
            </span>
          ))}
        </h2>

        <p className={styles.description}>{FINAL_CTA.description}</p>

        <Button
          variant="primary"
          size="lg"
          to={isAuthenticated ? '/dashboard' : '/register'}
          iconRight={
            <img
              src={SHARED_ICONS.arrowRight}
              alt=""
              width={16}
              height={16}
              aria-hidden="true"
            />
          }
        >
          {FINAL_CTA.ctaLabel}
        </Button>

        <p className={styles.footnote}>{FINAL_CTA.footnote}</p>
      </div>
    </section>
  );
}
