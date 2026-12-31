import { BRAND, FOOTER_COLUMNS } from '../../data/landingData.js';
import BrandLogo from '../ui/BrandLogo.jsx';
import styles from './Footer.module.css';

/**
 * Landing-page footer matching Figma node 1:1033 ("Footer - 15. FOOTER").
 * Contains brand column, authorized-testing disclaimer, Platform & Explore
 * section links, copyright, and mono tagline.
 */
export default function Footer() {
  return (
    <footer className={styles.footer}>
      <div className={`ws-container ${styles.inner}`}>
        <div className={styles.topGrid}>
          <div className={styles.brandCol}>
            <BrandLogo variant="footer" href="#home" />
            <p className={styles.tagline}>{BRAND.tagline}</p>
            <p className={styles.disclaimer}>{BRAND.disclaimer}</p>
          </div>

          {FOOTER_COLUMNS.map((column) => (
            <nav
              key={column.id}
              className={styles.linkCol}
              aria-label={`${column.title} links`}
            >
              <h3 className={styles.colHeading}>{column.title}</h3>
              <ul className={styles.linkList}>
                {column.links.map((link) => (
                  <li key={link.label}>
                    <a href={link.href} className={styles.linkItem}>
                      {link.label}
                    </a>
                  </li>
                ))}
              </ul>
            </nav>
          ))}
        </div>

        <div className={styles.bottomBar}>
          <p className={styles.copyright}>{BRAND.copyright}</p>
          <p className={styles.footerNote}>{BRAND.footerNote}</p>
        </div>
      </div>
    </footer>
  );
}
