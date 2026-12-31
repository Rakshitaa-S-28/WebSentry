import styles from './Badge.module.css';

const SEVERITY_VARIANTS = new Set(['critical', 'high', 'medium', 'low', 'info']);

/**
 * Reusable pill/tag badge component matching Figma's eyebrow, tool,
 * capability tag, and vulnerability severity badges.
 */
export default function Badge({
  children,
  variant = 'tool',
  dot = false,
  className = '',
}) {
  const isSeverity = SEVERITY_VARIANTS.has(variant);
  const classes = [
    styles.badge,
    isSeverity ? styles.severity : '',
    styles[variant] || '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <span className={classes}>
      {dot && <span className={styles.dot} aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}
