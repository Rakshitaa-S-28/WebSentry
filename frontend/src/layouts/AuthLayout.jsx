import BrandLogo from '../components/ui/BrandLogo.jsx';
import styles from './AuthLayout.module.css';

/**
 * Shared dark WebSentry layout shell for Login and Register pages.
 */
export default function AuthLayout({ title, subtitle, children }) {
  return (
    <div className={styles.shell}>
      <div className={styles.glow} aria-hidden="true" />
      <main className={styles.cardWrap}>
        <BrandLogo variant="header" href="/" />
        <section className={styles.card} aria-labelledby="auth-page-title">
          <h1 id="auth-page-title" className={styles.heading}>
            {title}
          </h1>
          {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
          <div className={styles.body}>{children}</div>
        </section>
        <p className={styles.disclaimer}>
          Built for developers, security learners and authorized testing environments.
        </p>
      </main>
    </div>
  );
}
