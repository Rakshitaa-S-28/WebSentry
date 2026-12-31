import styles from './IconBox.module.css';

/**
 * Rounded square container for Figma SVG icons.
 * Uses the image's natural root width/height rather than forcing 100% sizing.
 */
export default function IconBox({
  src,
  alt = '',
  iconSize = 20,
  size = 'sm',
  surface = 'surface',
  className = '',
}) {
  const classes = [styles.iconBox, styles[size], styles[surface], className]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={classes}>
      <img
        src={src}
        alt={alt}
        width={iconSize}
        height={iconSize}
        aria-hidden={alt === '' ? 'true' : undefined}
      />
    </div>
  );
}
