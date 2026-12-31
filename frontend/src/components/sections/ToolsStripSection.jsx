import { Fragment } from 'react';
import { TOOLS_STRIP } from '../../data/landingData.js';
import Badge from '../ui/Badge.jsx';
import styles from './ToolsStripSection.module.css';

/**
 * Integrated security capabilities and engines strip matching Figma node 1:198
 * ("Section - Integrated Security Capabilities and Tools").
 */
export default function ToolsStripSection() {
  return (
    <section
      className={styles.strip}
      aria-label="Integrated security capabilities and engines"
    >
      <div className={`ws-container ${styles.inner}`}>
        <div className={styles.capabilities} role="list">
          {TOOLS_STRIP.capabilities.map((item, index) => (
            <Fragment key={item.id}>
              <div className={styles.capItem} role="listitem">
                <img
                  src={item.icon}
                  alt=""
                  width={14}
                  height={14}
                  aria-hidden="true"
                />
                <span>{item.label}</span>
              </div>
              {index < TOOLS_STRIP.capabilities.length - 1 && (
                <span className={styles.separator} aria-hidden="true">
                  |
                </span>
              )}
            </Fragment>
          ))}
        </div>

        <div className={styles.engines}>
          <span className={styles.enginesLabel}>{TOOLS_STRIP.enginesLabel}</span>
          {TOOLS_STRIP.engines.map((engine) => (
            <Badge key={engine} variant="tool">
              {engine}
            </Badge>
          ))}
        </div>
      </div>
    </section>
  );
}
