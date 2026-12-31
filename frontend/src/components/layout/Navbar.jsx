import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { NAV_ACTIONS, NAV_LINKS } from '../../data/landingData.js';
import { useAuth } from '../../context/AuthContext.jsx';
import BrandLogo from '../ui/BrandLogo.jsx';
import Button from '../ui/Button.jsx';
import styles from './Navbar.module.css';

/**
 * Sticky top navigation bar matching Figma node 1:4 ("Header - 3. NAVIGATION BAR").
 * Desktop shows Logo | 5 Section Links | Sign In + Get Started (or Dashboard + Log Out
 * when signed in). Below 960px, collapses cleanly into an accessible mobile drawer.
 */
export default function Navbar() {
  const { isAuthenticated, logout } = useAuth();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeId, setActiveId] = useState(NAV_LINKS[0].id);

  async function handleLogout() {
    setMenuOpen(false);
    await logout();
    navigate('/');
  }

  // Close mobile menu when pressing Escape or widening back to desktop.
  useEffect(() => {
    if (!menuOpen) return undefined;

    function handleKeyDown(event) {
      if (event.key === 'Escape') {
        setMenuOpen(false);
      }
    }

    function handleResize() {
      if (window.innerWidth >= 960) {
        setMenuOpen(false);
      }
    }

    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('resize', handleResize);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('resize', handleResize);
    };
  }, [menuOpen]);

  function handleNavClick(id) {
    setActiveId(id);
    setMenuOpen(false);
  }

  return (
    <header className={styles.header}>
      <div className={`ws-container ${styles.inner}`}>
        <BrandLogo
          variant="header"
          href="#home"
          onClick={() => handleNavClick('home')}
        />

        <nav className={styles.nav} aria-label="Primary navigation">
          {NAV_LINKS.map((link) => {
            const isActive = activeId === link.id;
            return (
              <a
                key={link.id}
                href={link.href}
                className={`${styles.navLink} ${isActive ? styles.navLinkActive : ''}`}
                aria-current={isActive ? 'true' : undefined}
                onClick={() => handleNavClick(link.id)}
              >
                {link.label}
              </a>
            );
          })}
        </nav>

        <div className={styles.actions}>
          {isAuthenticated ? (
            <>
              <Button variant="tertiary" size="sm" onClick={handleLogout}>
                Log Out
              </Button>
              <Button variant="primary" size="sm" to="/dashboard">
                Dashboard
              </Button>
            </>
          ) : (
            <>
              <Button variant="tertiary" size="sm" to="/login">
                {NAV_ACTIONS.signIn}
              </Button>
              <Button variant="primary" size="sm" to="/register">
                {NAV_ACTIONS.getStarted}
              </Button>
            </>
          )}
        </div>

        <button
          type="button"
          className={`${styles.menuToggle} ${menuOpen ? styles.menuToggleOpen : ''}`}
          aria-expanded={menuOpen}
          aria-controls="ws-mobile-nav"
          aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          onClick={() => setMenuOpen((prev) => !prev)}
        >
          <span className={styles.menuBars} aria-hidden="true">
            <span className={styles.bar} />
            <span className={styles.bar} />
            <span className={styles.bar} />
          </span>
        </button>
      </div>

      <div
        id="ws-mobile-nav"
        className={`${styles.mobileMenu} ${menuOpen ? styles.mobileMenuOpen : ''}`}
        hidden={!menuOpen}
      >
        <div className={`ws-container ${styles.mobileMenuInner}`}>
          <nav aria-label="Mobile navigation">
            <ul className={styles.mobileNavList}>
              {NAV_LINKS.map((link) => {
                const isActive = activeId === link.id;
                return (
                  <li key={link.id}>
                    <a
                      href={link.href}
                      className={`${styles.mobileNavLink} ${
                        isActive ? styles.mobileNavLinkActive : ''
                      }`}
                      aria-current={isActive ? 'true' : undefined}
                      onClick={() => handleNavClick(link.id)}
                    >
                      {link.label}
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>

          <div className={styles.mobileActions}>
            {isAuthenticated ? (
              <>
                <Button variant="secondary" size="md" fullWidth onClick={handleLogout}>
                  Log Out
                </Button>
                <Button
                  variant="primary"
                  size="md"
                  fullWidth
                  to="/dashboard"
                  onClick={() => setMenuOpen(false)}
                >
                  Dashboard
                </Button>
              </>
            ) : (
              <>
                <Button
                  variant="secondary"
                  size="md"
                  fullWidth
                  to="/login"
                  onClick={() => setMenuOpen(false)}
                >
                  {NAV_ACTIONS.signIn}
                </Button>
                <Button
                  variant="primary"
                  size="md"
                  fullWidth
                  to="/register"
                  onClick={() => setMenuOpen(false)}
                >
                  {NAV_ACTIONS.getStarted}
                </Button>
              </>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
