import { HERO_CONTENT, SHARED_ICONS } from '../../data/landingData.js';
import { useAuth } from '../../context/AuthContext.jsx';
import Badge from '../ui/Badge.jsx';
import Button from '../ui/Button.jsx';
import HeroDashboardPreview from './HeroDashboardPreview.jsx';
import styles from './HeroSection.module.css';

/**
 * Hero section matching Figma node 1:31 ("Section - 4. HERO SECTION").
 * Pairs left-column marketing copy and CTAs with the right-column illustrative
 * product dashboard mockup.
 */
export default function HeroSection() {
  const { isAuthenticated } = useAuth();
  const primaryTarget = isAuthenticated ? '/dashboard' : '/register';

  return (
    <section
      id={HERO_CONTENT.id}
      className={`ws-section ws-section--base ${styles.hero}`}
      aria-labelledby="hero-heading"
    >
      <div className={styles.ambientGlow} aria-hidden="true" />

      <div className={`ws-container ${styles.container}`}>
        <div className={styles.grid}>
          <div className={styles.copyCol}>
            <div className={styles.badgeWrap}>
              <Badge variant="eyebrow" dot className={styles.badgeText}>
                {HERO_CONTENT.badge}
              </Badge>
            </div>

            <h1 id="hero-heading" className={styles.headline}>
              {HERO_CONTENT.titleLines.map((line) => (
                <span
                  key={line.text}
                  className={
                    line.gradient ? styles.gradientLine : styles.plainLine
                  }
                >
                  {line.text}
                </span>
              ))}
            </h1>

            <p className={styles.description}>{HERO_CONTENT.description}</p>

            <div className={styles.ctaRow}>
              <Button
                variant="primary"
                size="md"
                to={primaryTarget}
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
                {HERO_CONTENT.primaryCta}
              </Button>

              <Button
                variant="secondary"
                size="md"
                href={HERO_CONTENT.secondaryCta.href}
              >
                {HERO_CONTENT.secondaryCta.label}
              </Button>
            </div>

            <p className={styles.footnote}>
              <img
                src={HERO_CONTENT.footnoteIcon}
                alt=""
                width={16}
                height={16}
                className={styles.footnoteIcon}
                aria-hidden="true"
              />
              <span>{HERO_CONTENT.footnote}</span>
            </p>
          </div>

          <div className={styles.previewCol}>
            <HeroDashboardPreview />
          </div>
        </div>
      </div>
    </section>
  );
}
