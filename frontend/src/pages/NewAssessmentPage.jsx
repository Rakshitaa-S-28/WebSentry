import { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { assessmentsApi } from '../services/api.js';
import DashboardLayout from '../layouts/DashboardLayout.jsx';
import Badge from '../components/ui/Badge.jsx';
import Button from '../components/ui/Button.jsx';
import urlIcon from '../assets/icons/input-url-lock.svg';
import sourceIcon from '../assets/icons/input-source-code.svg';
import depIcon from '../assets/icons/input-dependency-file.svg';
import apiIcon from '../assets/icons/input-api-spec.svg';
import httpIcon from '../assets/icons/cap-http-analysis.svg';
import configIcon from '../assets/icons/input-config-file.svg';
import styles from './NewAssessmentPage.module.css';

const INPUT_OPTIONS = [
  {
    inputType: 'website_url',
    assessmentType: 'dast',
    badge: 'DAST',
    title: 'Website URL (DAST)',
    description: 'Checks a running website for security weaknesses.',
    icon: urlIcon,
    mode: 'url',
    placeholder: 'https://example.com',
    formats: 'Public http:// or https:// URLs (up to 2,048 characters)',
    example: 'https://example.com',
    maxLabel: 'URL only (SSRF protected)',
    policy:
      'Public HTTP/HTTPS URLs only. Localhost, private IPs, link-local, and cloud metadata ranges are blocked automatically. Scans are passive-first and require explicit authorization.',
  },
  {
    inputType: 'source_code',
    assessmentType: 'sast',
    badge: 'SAST',
    title: 'Source Code (SAST)',
    description: 'Checks application code for potentially unsafe patterns.',
    icon: sourceIcon,
    mode: 'file',
    accept:
      '.py,.js,.jsx,.ts,.tsx,.java,.go,.php,.rb,.cs,.c,.cpp,.h,.html,.sql,.zip,.tar.gz,.tgz',
    formats:
      '.py, .js, .jsx, .ts, .tsx, .java, .go, .php, .rb, .cs, .c, .cpp, .h, .html, .sql, .zip, .tar.gz, .tgz',
    example: 'app.py or project-src.zip',
    maxMb: 25,
    maxLabel: 'Max 25 MB',
    policy:
      'Single .css files are not supported by Semgrep AST rules and are rejected at upload. Uploaded code is never executed, and archives are checked for path traversal and zip bombs.',
  },
  {
    inputType: 'dependency_file',
    assessmentType: 'sca',
    badge: 'SCA',
    title: 'Dependency Files (SCA)',
    description: 'Checks third-party libraries for known vulnerabilities.',
    icon: depIcon,
    mode: 'file',
    accept: '.json,.txt,.lock,.yaml,.yml,.mod',
    allowedExactNames: [
      'package-lock.json',
      'yarn.lock',
      'pnpm-lock.yaml',
      'requirements.txt',
      'pipfile.lock',
      'poetry.lock',
      'uv.lock',
      'go.mod',
      'cargo.lock',
      'composer.lock',
    ],
    formats:
      'package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, Pipfile.lock, poetry.lock, uv.lock, go.mod, Cargo.lock, composer.lock',
    example: 'requirements.txt or package-lock.json',
    maxMb: 5,
    maxLabel: 'Max 5 MB',
    policy:
      'Lockfiles are scanned with OSV-Scanner (--no-resolve). Unpinned manifests such as package.json, pom.xml, go.sum, and Gemfile.lock are rejected at upload.',
  },
  {
    inputType: 'api_spec',
    assessmentType: 'api_security',
    badge: 'API Security',
    title: 'API Specification',
    description: 'Reviews API documentation for security gaps.',
    icon: apiIcon,
    mode: 'file',
    accept: '.json,.yaml,.yml',
    formats: '.json, .yaml, .yml (OpenAPI 3.x or Swagger 2.0 with paths)',
    example: 'openapi.yaml or swagger.json',
    maxMb: 5,
    maxLabel: 'Max 5 MB',
    policy:
      'Document must include an openapi or swagger field and a paths object. YAML is parsed safely with yaml.safe_load only.',
  },
  {
    inputType: 'http_traffic',
    assessmentType: 'http_analysis',
    badge: 'HTTP Traffic',
    title: 'HTTP Traffic',
    description: 'Reviews recorded web requests and responses for security issues.',
    icon: httpIcon,
    mode: 'file',
    accept: '.har,.json,.txt,.http,.log',
    formats: '.har or .json (with log.entries array), .txt, .http, .log',
    example: 'session.har or traffic.http',
    maxMb: 10,
    maxLabel: 'Max 10 MB',
    policy:
      'HAR and JSON uploads must contain a log.entries array. Sensitive values such as tokens and cookies are automatically redacted in evidence.',
  },
  {
    inputType: 'config_file',
    assessmentType: 'config_audit',
    badge: 'Config Audit',
    title: 'Configuration Files',
    description: 'Checks application and server settings for security weaknesses.',
    icon: configIcon,
    mode: 'file',
    accept: '.conf,.ini,.cfg,.json,.yaml,.yml,.toml,.xml,.nginx,.htaccess,.example,.sample',
    blockedExactNames: ['.env', '.env.local', '.env.production', '.env.development'],
    formats:
      '.conf, .ini, .cfg, .json, .yaml, .yml, .toml, .xml, .nginx, .htaccess, .env.example, .env.sample',
    example: 'nginx.conf or .env.example',
    maxMb: 2,
    maxLabel: 'Max 2 MB',
    policy:
      'Live secret files (.env, .env.local, .env.production, .env.development) are blocked automatically to prevent accidental credential storage.',
  },
];

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Guided assessment creation page supporting all 6 WebSentry input types.
 * Connects strictly to Phase 5 backend endpoints and queues validated inputs.
 */
export default function NewAssessmentPage() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);
  const submitLockRef = useRef(false);

  const [selectedType, setSelectedType] = useState(INPUT_OPTIONS[0].inputType);
  const [targetUrl, setTargetUrl] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(null);
  const [error, setError] = useState('');

  const activeOption = useMemo(
    () => INPUT_OPTIONS.find((opt) => opt.inputType === selectedType) || INPUT_OPTIONS[0],
    [selectedType]
  );

  function handleSelectType(nextType) {
    setSelectedType(nextType);
    setSelectedFile(null);
    setError('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  function handleFileChosen(file) {
    if (!file) return;
    setError('');
    const lowerName = file.name.toLowerCase();

    if (activeOption.blockedExactNames?.includes(lowerName)) {
      setSelectedFile(null);
      setError(
        `Uploading live environment file '${file.name}' is blocked for security. Upload '.env.example' or '.env.sample' instead.`
      );
      return;
    }

    if (activeOption.allowedExactNames) {
      if (!activeOption.allowedExactNames.includes(lowerName)) {
        setSelectedFile(null);
        setError(
          `'${file.name}' is not supported for ${activeOption.title}. Accepted files: ${activeOption.formats}.`
        );
        return;
      }
    } else if (activeOption.accept) {
      const allowedList = activeOption.accept.split(',').map((ext) => ext.trim().toLowerCase());
      const matchesExt = allowedList.some((ext) => lowerName.endsWith(ext));
      if (!matchesExt) {
        setSelectedFile(null);
        setError(
          `'${file.name}' is not an accepted format for ${activeOption.title}. Supported: ${activeOption.formats}.`
        );
        return;
      }
    }

    if (activeOption.maxMb && file.size > activeOption.maxMb * 1024 * 1024) {
      setSelectedFile(null);
      setError(
        `'${file.name}' (${formatBytes(file.size)}) exceeds the ${activeOption.maxMb} MB limit for ${activeOption.title}.`
      );
      return;
    }

    if (file.size === 0) {
      setSelectedFile(null);
      setError(`'${file.name}' is empty. Please choose a non-empty file.`);
      return;
    }

    setSelectedFile(file);
  }

  function handleDrop(event) {
    event.preventDefault();
    setIsDragging(false);
    const dropped = event.dataTransfer?.files?.[0];
    if (dropped) {
      handleFileChosen(dropped);
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (submitLockRef.current) return;
    setError('');

    if (!authorized) {
      setError('Please confirm that you are authorized to assess this target or artifact.');
      return;
    }

    if (activeOption.mode === 'url') {
      const trimmed = targetUrl.trim();
      if (!trimmed) {
        setError('Please enter a valid http:// or https:// target URL.');
        return;
      }
      if (!/^https?:\/\//i.test(trimmed)) {
        setError('Target URL must begin with http:// or https://.');
        return;
      }

      submitLockRef.current = true;
      setSubmitting(true);
      setUploadProgress(null);
      try {
        const created = await assessmentsApi.createUrl({
          assessment_type: activeOption.assessmentType,
          input_type: activeOption.inputType,
          input_reference: trimmed,
          target_authorized: true,
        });
        navigate(`/assessments/${encodeURIComponent(created.assessment_id)}`, {
          replace: true,
          state: { justCreated: true },
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to queue assessment.');
      } finally {
        submitLockRef.current = false;
        setSubmitting(false);
      }
      return;
    }

    if (!selectedFile) {
      setError('Please select a file to upload before submitting.');
      return;
    }

    submitLockRef.current = true;
    setSubmitting(true);
    setUploadProgress(0);
    try {
      const formData = new FormData();
      formData.append('assessment_type', activeOption.assessmentType);
      formData.append('input_type', activeOption.inputType);
      formData.append('target_authorized', 'true');
      formData.append('file', selectedFile);

      const created = await assessmentsApi.createUploadWithProgress(
        formData,
        (pct) => setUploadProgress(pct)
      );
      navigate(`/assessments/${encodeURIComponent(created.assessment_id)}`, {
        replace: true,
        state: { justCreated: true },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to upload file.');
      setUploadProgress(null);
    } finally {
      submitLockRef.current = false;
      setSubmitting(false);
    }
  }

  return (
    <DashboardLayout activeTab="assessments" title="New Assessment">
      <div className={styles.stack}>
        <div className={styles.introBar}>
          <p className={styles.introText}>
            <strong>How it works:</strong> Choose an input type, upload or enter your
            target, and queue the assessment. <strong>No scan runs automatically</strong>{' '}
            — after queueing, review the details page and click <strong>Start Scan</strong>{' '}
            to begin analysis.
          </p>
          <Button variant="secondary" size="sm" to="/dashboard?tab=assessments">
            Back to Assessments
          </Button>
        </div>

        <section className={styles.panel} aria-labelledby="input-type-heading">
          <div className={styles.panelHeader}>
            <h2 id="input-type-heading" className={styles.panelTitle}>
              1. Choose Assessment Input Type
            </h2>
            <Badge variant="tag-blue">{activeOption.badge}</Badge>
          </div>

          <div
            className={styles.optionsGrid}
            role="radiogroup"
            aria-label="Assessment input types"
          >
            {INPUT_OPTIONS.map((option) => {
              const isSelected = option.inputType === selectedType;
              return (
                <button
                  key={option.inputType}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  className={`${styles.optionCard} ${
                    isSelected ? styles.optionCardSelected : ''
                  }`}
                  onClick={() => handleSelectType(option.inputType)}
                >
                  <div className={styles.optionTop}>
                    <span className={styles.iconBox}>
                      <img src={option.icon} alt="" width={20} height={20} aria-hidden="true" />
                    </span>
                    <Badge variant={isSelected ? 'tag-blue' : 'tool'}>
                      {option.badge}
                    </Badge>
                  </div>
                  <span className={styles.optionTitle}>{option.title}</span>
                  <span className={styles.optionDesc}>{option.description}</span>
                </button>
              );
            })}
          </div>
        </section>

        <form className={styles.panel} onSubmit={handleSubmit} noValidate>
          <div className={styles.panelHeader}>
            <h2 className={styles.panelTitle}>2. Provide {activeOption.title}</h2>
            <span className={styles.limitTag}>{activeOption.maxLabel}</span>
          </div>

          <div className={styles.formBody}>
            <div className={styles.guidanceBox}>
              <div className={styles.guidanceItem}>
                <span className={styles.guidanceLabel}>Supported formats</span>
                <span className={styles.guidanceValue}>{activeOption.formats}</span>
              </div>
              <div className={styles.guidanceItem}>
                <span className={styles.guidanceLabel}>Limit</span>
                <span className={styles.guidanceValue}>{activeOption.maxLabel}</span>
              </div>
              <div className={styles.guidanceItem}>
                <span className={styles.guidanceLabel}>Example</span>
                <span className={`${styles.guidanceValue} ${styles.guidanceMono}`}>
                  {activeOption.example}
                </span>
              </div>
            </div>
            {activeOption.mode === 'url' ? (
              <div className={styles.fieldGroup}>
                <label htmlFor="target-url-input" className={styles.label}>
                  Target Website URL
                </label>
                <input
                  id="target-url-input"
                  type="url"
                  className={styles.input}
                  placeholder={activeOption.placeholder}
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  autoComplete="url"
                  required
                />
                <p className={styles.helperText}>{activeOption.policy}</p>
              </div>
            ) : (
              <div className={styles.fieldGroup}>
                <span className={styles.label}>Upload Artifact</span>
                <div
                  className={`${styles.dropZone} ${
                    isDragging ? styles.dropZoneDragging : ''
                  }`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsDragging(true);
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                  aria-label={`Select file for ${activeOption.title}`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    className={styles.hiddenFileInput}
                    accept={activeOption.accept}
                    onChange={(e) => handleFileChosen(e.target.files?.[0] || null)}
                  />
                  {selectedFile ? (
                    <div className={styles.selectedFileBox}>
                      <span className={styles.selectedFileName}>{selectedFile.name}</span>
                      <span className={styles.selectedFileMeta}>
                        {formatBytes(selectedFile.size)} · Click to replace file
                      </span>
                    </div>
                  ) : (
                    <div className={styles.dropPrompt}>
                      <span className={styles.dropPromptTitle}>
                        Drag &amp; drop a file here, or click to browse
                      </span>
                      <span className={styles.dropPromptSub}>
                        Allowed: {activeOption.formats}
                      </span>
                      <span className={styles.dropPromptSub}>
                        Maximum size: {activeOption.maxMb} MB
                      </span>
                    </div>
                  )}
                </div>
                <p className={styles.helperText}>{activeOption.policy}</p>
              </div>
            )}

            <label className={styles.checkboxRow}>
              <input
                type="checkbox"
                className={styles.checkbox}
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              <span>
                I confirm that I own this target/artifact or have explicit written
                authorization to submit it for security assessment.
              </span>
            </label>

            {uploadProgress !== null && submitting && (
              <div className={styles.progressWrap} role="status" aria-live="polite">
                <div className={styles.progressMeta}>
                  <span>Uploading artifact…</span>
                  <span>{uploadProgress}%</span>
                </div>
                <div className={styles.progressTrack}>
                  <div
                    className={styles.progressFill}
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}

            {error && (
              <div className={styles.errorBox} role="alert">
                {error}
              </div>
            )}

            <div className={styles.actions}>
              <Button variant="secondary" to="/dashboard?tab=assessments" disabled={submitting}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={submitting}>
                {submitting ? 'Validating & Queueing…' : 'Create & Queue Assessment'}
              </Button>
            </div>
          </div>
        </form>
      </div>
    </DashboardLayout>
  );
}
