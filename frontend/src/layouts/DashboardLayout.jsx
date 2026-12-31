import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { HERO_DASHBOARD } from '../data/landingData.js';
import { useAuth } from '../context/AuthContext.jsx';
import BrandLogo from '../components/ui/BrandLogo.jsx';
import Button from '../components/ui/Button.jsx';
import styles from './DashboardLayout.module.css';

/**
 * Authenticated workspace layout shell mirroring the Hero Dashboard Preview
 * aesthetic and WebSentry design tokens.
 */
export default function DashboardLayout({
  activeTab,
  onSelectTab,
  title,
  children,
}) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  async function handleLogout() {
    navigate('/', { replace: true });
    await logout();
  }

  function handleTab(tabId) {
    if (typeof onSelectTab === 'function') {
      onSelectTab(tabId);
    } else {
      navigate(`/dashboard?tab=${encodeURIComponent(tabId)}`);
    }
    setSidebarOpen(false);
  }

  return (
    <div className={styles.shell}>
      <aside
        className={`${styles.sidebar} ${sidebarOpen ? styles.sidebarOpen : ''}`}
        aria-label="Dashboard navigation"
      >
        <div className={styles.sidebarTop}>
          <BrandLogo variant="header" href="/" />

          <nav aria-label="Workspace sections">
            <ul className={styles.navList}>
              {HERO_DASHBOARD.sidebarItems.map((item) => {
                const isActive = activeTab === item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      className={`${styles.navBtn} ${
                        isActive ? styles.navBtnActive : ''
                      }`}
                      aria-current={isActive ? 'page' : undefined}
                      onClick={() => handleTab(item.id)}
                    >
                      <img
                        src={item.icon}
                        alt=""
                        width={16}
                        height={16}
                        aria-hidden="true"
                      />
                      <span>{item.label}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </nav>
        </div>

        <div className={styles.userCard}>
          <span className={styles.envLabel}>Authorized Workspace</span>
          <div>
            <p className={styles.userName}>{user?.full_name || 'WebSentry User'}</p>
            <p className={styles.userEmail}>{user?.email}</p>
          </div>
          <Button variant="secondary" size="sm" fullWidth onClick={handleLogout}>
            Log Out
          </Button>
        </div>
      </aside>

      <div className={styles.mainWrap}>
        <header className={styles.topBar}>
          <div className={styles.topBarLeft}>
            <button
              type="button"
              className={styles.mobileToggle}
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((prev) => !prev)}
            >
              {sidebarOpen ? 'Close' : 'Menu'}
            </button>
            <h1 className={styles.pageTitle}>{title}</h1>
          </div>

          <div className={styles.topBarRight}>
            <Button variant="tertiary" size="sm" to="/">
              Landing Page
            </Button>
            <Button variant="primary" size="sm" to="/assessments/new">
              New Assessment
            </Button>
          </div>
        </header>

        <main className={styles.content}>{children}</main>
      </div>
    </div>
  );
}
