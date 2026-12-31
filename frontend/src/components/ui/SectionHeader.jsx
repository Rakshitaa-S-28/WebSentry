import styles from './SectionHeader.module.css';

/**
 * Shared eyebrow + H2 + optional intro paragraph block used across sections.
 */
export default function SectionHeader({
  eyebrow,
  title,
  titleLines,
  subtitle,
  align = 'left',
  compact = false,
  headingId,
  className = '',
}) {
  const classes = [
    styles.header,
    align === 'center' ? styles.center : '',
    compact ? styles.compact : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={classes}>
      {eyebrow && <p className={styles.eyebrow}>{eyebrow}</p>}
      <h2 id={headingId} className={styles.title}>
        {Array.isArray(titleLines)
          ? titleLines.map((line, index) => (
              <span key={line}>
                {line}
                {index < titleLines.length - 1 && <br />}
              </span>
            ))
          : title}
      </h2>
      {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
    </div>
  );
}
