import { HOW_IT_WORKS_SECTION, SHARED_ICONS } from '../../data/landingData.js';
import { useAuth } from '../../context/AuthContext.jsx';
import Button from '../ui/Button.jsx';
import SectionHeader from '../ui/SectionHeader.jsx';
import styles from './HowItWorksSection.module.css';

/**
 * How It Works workflow section matching Figma node 1:583
 * ("Section - 9. HOW IT WORKS SECTION").
 */
export default function HowItWorksSection() {
  const { isAuthenticated } = useAuth();
  const lastIndex = HOW_IT_WORKS_SECTION.steps.length - 1;

  return (
    <section
      id={HOW_IT_WORKS_SECTION.id}
      className="ws-section ws-section--surface"
      aria-labelledby="how-it-works-heading"
    >
      <div className={`ws-container ${styles.layout}`}>
        <SectionHeader
          eyebrow={HOW_IT_WORKS_SECTION.eyebrow}
          title={HOW_IT_WORKS_SECTION.title}
          subtitle={HOW_IT_WORKS_SECTION.subtitle}
          headingId="how-it-works-heading"
        />

        <ol className={styles.stepsWrap}>
          <li className={styles.connectorLine} aria-hidden="true" />
          {HOW_IT_WORKS_SECTION.steps.map((step, index) => {
            const circleClass = [
              styles.circle,
              index === 0 ? styles.circleFirst : '',
              index === lastIndex ? styles.circleLast : '',
            ]
              .filter(Boolean)
              .join(' ');

            return (
              <li key={step.number} className={styles.step}>
                <div className={styles.stepTop}>
                  <div className={circleClass}>
                    <img
                      src={step.icon}
                      alt=""
                      width={20}
                      height={20}
                      aria-hidden="true"
                    />
                  </div>
                  <span className={styles.stepNumber}>{step.number}</span>
                </div>

                <div className={styles.stepText}>
                  <h3 className={styles.stepTitle}>{step.title}</h3>
                  <p className={styles.stepDescription}>{step.description}</p>
                </div>
              </li>
            );
          })}
        </ol>

        <div className={styles.ctaWrap}>
          <Button
            variant="primary"
            size="md"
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
            {HOW_IT_WORKS_SECTION.ctaLabel}
          </Button>
        </div>
      </div>
    </section>
  );
}
