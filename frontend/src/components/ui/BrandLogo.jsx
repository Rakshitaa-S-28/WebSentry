import { BRAND } from '../../data/landingData.js';
import styles from './BrandLogo.module.css';

/**
 * Reusable WebSentry shield logo mark + wordmark.
 * Preserves Figma's exact SVG sizes (28px in Navbar, 24px in Footer).
 */
export default function BrandLogo({ variant = 'header', href = '#home', onClick }) {
  const isFooter = variant === 'footer';
  const iconSrc = isFooter ? BRAND.logoFooter : BRAND.logoHeader;
  const iconSize = isFooter ? 24 : 28;
  const wordmarkClass = isFooter ? styles.footerWordmark : styles.headerWordmark;

  const content = (
    <>
      <img
        src={iconSrc}
        alt=""
        width={iconSize}
        height={iconSize}
        aria-hidden="true"
      />
      <span className={`${styles.wordmark} ${wordmarkClass}`}>{BRAND.name}</span>
    </>
  );

  if (href) {
    return (
      <a
        href={href}
        className={styles.logo}
        aria-label={`${BRAND.name} home`}
        onClick={onClick}
      >
        {content}
      </a>
    );
  }

  return <div className={styles.logo}>{content}</div>;
}
