import { Link } from 'react-router-dom';
import styles from './Button.module.css';

/**
 * Reusable WebSentry button / link-button component.
 *
 * - Pass `to` for internal React Router navigation (`/login`, `/dashboard`).
 * - Pass `href` for in-page hash anchors (`#capabilities`).
 * - Pass `upcoming` for genuinely disabled future-phase buttons.
 * - Otherwise renders a semantic `<button type={type}>`.
 */
export default function Button({
  children,
  variant = 'primary',
  size = 'md',
  type = 'button',
  to,
  href,
  iconRight,
  fullWidth = false,
  upcoming = false,
  upcomingNote = 'Available in an upcoming phase',
  disabled = false,
  className = '',
  onClick,
  ...rest
}) {
  const classes = [
    styles.button,
    styles[variant],
    styles[size],
    upcoming ? styles.upcoming : '',
    fullWidth ? styles.fullWidth : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  const inner = (
    <>
      <span>{children}</span>
      {iconRight && (
        <span className={styles.icon} aria-hidden="true">
          {iconRight}
        </span>
      )}
    </>
  );

  if (upcoming) {
    return (
      <button
        type="button"
        className={classes}
        disabled
        title={upcomingNote}
        data-upcoming="true"
        {...rest}
      >
        {inner}
      </button>
    );
  }

  if (to) {
    return (
      <Link to={to} className={classes} onClick={onClick} {...rest}>
        {inner}
      </Link>
    );
  }

  if (href) {
    return (
      <a href={href} className={classes} onClick={onClick} {...rest}>
        {inner}
      </a>
    );
  }

  return (
    <button
      type={type}
      className={classes}
      disabled={disabled}
      onClick={disabled ? undefined : onClick}
      {...rest}
    >
      {inner}
    </button>
  );
}
