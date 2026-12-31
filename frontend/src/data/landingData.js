/*
 * Centralized data module for the WebSentry landing page.
 * All copy, metrics, links, and icon imports match the extracted Figma design
 * (file "WebSentry", node-id 1:2). Do not replace with invented copy.
 */

// --- Brand & Shared Icons ---
import logoHeader from '../assets/icons/logo-websentry-header.svg';
import logoFooter from '../assets/icons/logo-websentry-footer.svg';
import arrowRight from '../assets/icons/arrow-right.svg';
import arrowRightCyan from '../assets/icons/arrow-right-cyan.svg';
import heroShieldNote from '../assets/icons/hero-shield-note.svg';
import checkCircle from '../assets/icons/check-circle.svg';

// --- Hero Dashboard Mockup Icons ---
import dashboardOverview from '../assets/icons/dashboard-overview.svg';
import dashboardAssessments from '../assets/icons/dashboard-assessments.svg';
import dashboardFindings from '../assets/icons/dashboard-findings.svg';
import dashboardReports from '../assets/icons/dashboard-reports.svg';

// --- Integrated Tools Strip Icons ---
import stripDast from '../assets/icons/strip-dast.svg';
import stripSast from '../assets/icons/strip-sast.svg';
import stripSca from '../assets/icons/strip-sca.svg';
import stripApiSecurity from '../assets/icons/strip-api-security.svg';
import stripHttpAnalysis from '../assets/icons/strip-http-analysis.svg';
import stripConfigAudit from '../assets/icons/strip-config-audit.svg';

// --- About Diagram Icons ---
import aboutCoreShield from '../assets/icons/about-core-shield.svg';
import aboutWebsiteUrl from '../assets/icons/about-website-url.svg';
import aboutHttpTraffic from '../assets/icons/about-http-traffic.svg';
import aboutConfigFiles from '../assets/icons/about-config-files.svg';

// --- Security Capabilities Icons ---
import capDast from '../assets/icons/cap-dast.svg';
import capSast from '../assets/icons/cap-sast.svg';
import capSca from '../assets/icons/cap-sca.svg';
import capApiSecurity from '../assets/icons/cap-api-security.svg';
import capHttpAnalysis from '../assets/icons/cap-http-analysis.svg';
import capConfigAudit from '../assets/icons/cap-config-audit.svg';

// --- Supported Inputs Icons ---
import inputUrlLock from '../assets/icons/input-url-lock.svg';
import inputSourceCode from '../assets/icons/input-source-code.svg';
import inputDependencyFile from '../assets/icons/input-dependency-file.svg';
import inputApiSpec from '../assets/icons/input-api-spec.svg';
import inputConfigFile from '../assets/icons/input-config-file.svg';

// --- How It Works Step Icons ---
import step01Submit from '../assets/icons/step-01-submit.svg';
import step03Run from '../assets/icons/step-03-run.svg';
import step04Review from '../assets/icons/step-04-review.svg';
import step05Remediate from '../assets/icons/step-05-remediate.svg';

// --- Why WebSentry Icons ---
import whyUnified from '../assets/icons/why-unified.svg';
import whyCentralized from '../assets/icons/why-centralized.svg';
import whyRecommendations from '../assets/icons/why-recommendations.svg';
import whyHistoryReports from '../assets/icons/why-history-reports.svg';

// --- Security & Responsible Testing Icons ---
import securityShieldHero from '../assets/icons/security-shield-hero.svg';
import securityAuth from '../assets/icons/security-auth.svg';
import securityAccessControl from '../assets/icons/security-access-control.svg';
import securityInputValidation from '../assets/icons/security-input-validation.svg';
import securitySafeFile from '../assets/icons/security-safe-file.svg';
import securityTargetVerify from '../assets/icons/security-target-verify.svg';
import securityControlledScan from '../assets/icons/security-controlled-scan.svg';
import securityActivityLog from '../assets/icons/security-activity-log.svg';

// --- FAQ & Final CTA Icons ---
import faqChevronOpen from '../assets/icons/faq-chevron-open.svg';
import faqChevronClosed from '../assets/icons/faq-chevron-closed.svg';
import ctaShield from '../assets/icons/cta-shield.svg';

export const SHARED_ICONS = {
  arrowRight,
  arrowRightCyan,
  checkCircle,
  faqChevronOpen,
  faqChevronClosed,
};

export const BRAND = {
  name: 'WebSentry',
  logoHeader,
  logoFooter,
  tagline:
    'Multi-Input Intelligent Web Application Security Assessment and Vulnerability Analysis Platform.',
  disclaimer:
    'WebSentry is intended for authorized security assessments, educational purposes and development environments. Users are responsible for ensuring they have permission to assess submitted applications and systems.',
  copyright: '© 2026 WebSentry. All rights reserved.',
  footerNote: 'Enterprise-grade security. Simplified experience.',
};

export const NAV_LINKS = [
  { id: 'home', label: 'Home', href: '#home' },
  { id: 'capabilities', label: 'Capabilities', href: '#capabilities' },
  { id: 'how-it-works', label: 'How It Works', href: '#how-it-works' },
  { id: 'about', label: 'About', href: '#about' },
  { id: 'faq', label: 'FAQ', href: '#faq' },
];

export const NAV_ACTIONS = {
  signIn: 'Sign In',
  getStarted: 'Get Started',
};

export const HERO_CONTENT = {
  id: 'home',
  badge: 'INTELLIGENT WEB APPLICATION SECURITY ASSESSMENT',
  titleLines: [
    { text: 'One Platform.', gradient: false },
    { text: 'Multiple', gradient: false },
    { text: 'Security Checks.', gradient: true },
    { text: 'Better Visibility.', gradient: false },
  ],
  description:
    'Web applications have more than one way of becoming vulnerable. From application code and third-party dependencies to APIs and server configurations, every layer deserves attention. WebSentry brings these security assessments together in one place, helping you identify potential weaknesses, understand their impact and take the right steps towards fixing them.',
  primaryCta: 'Start an Assessment',
  secondaryCta: { label: 'Explore Capabilities', href: '#capabilities' },
  footnote:
    'Built for developers, security learners and authorized testing environments.',
  footnoteIcon: heroShieldNote,
};

export const HERO_DASHBOARD = {
  id: 'dashboard-preview',
  windowPath: 'websentry.app / workspace / overview',
  previewBadge: 'Illustrative Preview',
  sidebarItems: [
    { id: 'overview', label: 'Overview', icon: dashboardOverview, active: true },
    { id: 'assessments', label: 'Assessments', icon: dashboardAssessments, active: false },
    { id: 'findings', label: 'Findings', icon: dashboardFindings, active: false },
    { id: 'reports', label: 'Reports', icon: dashboardReports, active: false },
  ],
  environmentLabel: 'ENVIRONMENT',
  environmentValue: 'Authorized Lab',
  heading: 'Security Overview',
  subtitle: 'Consolidated multi-input assessment telemetry',
  statusBadge: '6 Modules Active',
  metrics: [
    { id: 'assessments', label: 'Assessments', value: '24', tone: 'neutral' },
    { id: 'findings', label: 'Findings', value: '38', tone: 'neutral' },
    { id: 'critical', label: 'Critical', value: '3', tone: 'critical' },
    { id: 'high', label: 'High', value: '9', tone: 'high' },
  ],
  distributionTitle: 'Vulnerability Distribution by Severity',
  distributionTotal: '38 total',
  distribution: [
    { id: 'critical', label: 'Critical (3)', count: 3, tone: 'critical' },
    { id: 'high', label: 'High (9)', count: 9, tone: 'high' },
    { id: 'medium', label: 'Medium (15)', count: 15, tone: 'medium' },
    { id: 'low', label: 'Low (11)', count: 11, tone: 'low' },
  ],
  recentAssessmentsTitle: 'Recent Assessments',
  recentAssessments: [
    { target: 'staging-portal.local', status: 'Completed', tone: 'cyan' },
    { target: 'auth-service / src', status: 'Scanning', tone: 'soft-blue' },
    { target: 'openapi-v2.yaml', status: 'Completed', tone: 'muted' },
  ],
  activityTitle: 'Security Activity',
  activityItems: [
    { text: 'OWASP ZAP DAST profile finished', tone: 'blue' },
    { text: 'OSV-Scanner flagged 1 dependency', tone: 'cyan' },
    { text: 'Semgrep ruleset applied to repo', tone: 'muted' },
  ],
};

export const TOOLS_STRIP = {
  capabilities: [
    { id: 'dast', label: 'DAST', icon: stripDast },
    { id: 'sast', label: 'SAST', icon: stripSast },
    { id: 'sca', label: 'SCA', icon: stripSca },
    { id: 'api-security', label: 'API SECURITY', icon: stripApiSecurity },
    { id: 'http-analysis', label: 'HTTP ANALYSIS', icon: stripHttpAnalysis },
    { id: 'config-audit', label: 'CONFIGURATION AUDIT', icon: stripConfigAudit },
  ],
  enginesLabel: 'Integrated Engines:',
  engines: ['OWASP ZAP', 'Semgrep', 'OSV-Scanner'],
};

export const ABOUT_CONTENT = {
  id: 'about',
  eyebrow: 'ABOUT WEBSENTRY',
  titleLines: [
    'Security assessment',
    "shouldn't be scattered",
    'across different tools.',
  ],
  paragraphs: [
    'As web applications become more complex, identifying security weaknesses requires looking beyond the application itself. Vulnerabilities can exist in source code, third-party packages, API implementations, network communication and server configurations.',
    'WebSentry was developed with the idea of bringing these different security assessment processes under one roof. Instead of switching between multiple tools and manually combining their results, users can submit different types of application-related inputs and assess them through a centralized platform.',
    'By integrating established security testing tools and organizing their findings into a common reporting environment, WebSentry makes vulnerability assessment more accessible, structured and easier to understand.',
  ],
  callout:
    'Our goal is simple: make identifying security weaknesses easier and understanding how to address them even clearer.',
  diagramCore: {
    title: 'WebSentry Core',
    subtitle: 'Centralized Assessment',
    icon: aboutCoreShield,
  },
  diagramTopNodes: [
    { id: 'source-code', label: 'Source Code', icon: capSast },
    { id: 'dependencies', label: 'Dependencies', icon: capSca },
    { id: 'apis', label: 'APIs', icon: capApiSecurity },
  ],
  diagramBottomNodes: [
    { id: 'website-url', label: 'Website URL', icon: aboutWebsiteUrl },
    { id: 'http-traffic', label: 'HTTP Traffic', icon: aboutHttpTraffic },
    { id: 'config-files', label: 'Config Files', icon: aboutConfigFiles },
  ],
};

export const CAPABILITIES_SECTION = {
  id: 'capabilities',
  eyebrow: 'WHAT WE ANALYSE',
  titleLines: ['Security checks across', 'every important layer.'],
  subtitle:
    "A web application's security is only as strong as the components behind it. WebSentry combines multiple assessment approaches to help identify potential weaknesses across different parts of an application.",
  cards: [
    {
      number: '01',
      title: 'Dynamic Application Security Testing',
      description:
        'Assess running web applications to identify potential security weaknesses through dynamic testing.',
      icon: capDast,
      tags: [
        { label: 'DAST', variant: 'tag-blue' },
        { label: 'OWASP ZAP', variant: 'tag-cyan' },
      ],
    },
    {
      number: '02',
      title: 'Static Application Security Testing',
      description:
        'Examine application source code to identify potentially insecure coding patterns and weaknesses before deployment.',
      icon: capSast,
      tags: [
        { label: 'SAST', variant: 'tag-blue' },
        { label: 'Semgrep', variant: 'tag-cyan' },
      ],
    },
    {
      number: '03',
      title: 'Software Composition Analysis',
      description:
        'Review third-party dependencies and packages to identify known vulnerabilities that could affect application security.',
      icon: capSca,
      tags: [
        { label: 'SCA', variant: 'tag-blue' },
        { label: 'OSV-Scanner', variant: 'tag-cyan' },
      ],
    },
    {
      number: '04',
      title: 'API Security Assessment',
      description:
        'Examine submitted API specifications to identify potential security concerns in API definitions and configurations.',
      icon: capApiSecurity,
      tags: [{ label: 'API SECURITY', variant: 'tag-blue' }],
    },
    {
      number: '05',
      title: 'HTTP Traffic Analysis',
      description:
        'Analyse submitted HTTP traffic records to identify suspicious patterns and potential security-related concerns.',
      icon: capHttpAnalysis,
      tags: [{ label: 'HTTP ANALYSIS', variant: 'tag-blue' }],
    },
    {
      number: '06',
      title: 'Configuration Auditing',
      description:
        'Review submitted configuration files to identify potentially insecure settings and configuration-related weaknesses.',
      icon: capConfigAudit,
      tags: [{ label: 'CONFIGURATION AUDIT', variant: 'tag-blue' }],
    },
  ],
};

export const SUPPORTED_INPUTS_SECTION = {
  id: 'supported-inputs',
  eyebrow: 'FLEXIBLE INPUTS',
  title: 'Start with what you have.',
  subtitle:
    'Not every security assessment begins with the same information. Whether you have a running website, a source code repository or an API specification, WebSentry provides different input options to begin your assessment.',
  actionLink: { label: 'Explore Assessment Options', href: '#how-it-works' },
  cards: [
    {
      id: 'website-url',
      title: 'Website URL',
      description:
        'Enter the URL of an authorized web application to begin dynamic security assessment.',
      icon: capDast,
      snippetType: 'inline-icon',
      snippetIcon: inputUrlLock,
      snippetLines: ['https://staging-app.internal'],
    },
    {
      id: 'source-code',
      title: 'Source Code',
      description:
        'Submit your application source code to examine potentially insecure coding patterns.',
      icon: inputSourceCode,
      snippetType: 'code',
      snippetFirstLineTone: 'cyan',
      snippetIndentSecondLine: true,
      snippetLines: ['def query_user(uid):', 'return db.execute(stmt, (uid,))'],
    },
    {
      id: 'dependency-files',
      title: 'Dependency Files',
      description:
        'Upload dependency manifests to identify known vulnerabilities in third-party packages.',
      icon: capSca,
      snippetType: 'split-badge',
      snippetIcon: inputDependencyFile,
      snippetLines: ['package-manifest'],
      snippetBadge: 'OSV-Scanner',
    },
    {
      id: 'api-specifications',
      title: 'API Specifications',
      description:
        'Submit supported API definition files for API security assessment.',
      icon: inputApiSpec,
      snippetType: 'code',
      snippetFirstLineTone: 'blue',
      snippetLines: ['paths: /v1/assessments', 'security: bearerAuth'],
    },
    {
      id: 'http-traffic',
      title: 'HTTP Traffic',
      description:
        'Provide HTTP request and response records for traffic analysis.',
      icon: capHttpAnalysis,
      snippetType: 'code',
      snippetFirstLineTone: 'cyan',
      snippetLines: ['GET /api/session HTTP/1.1', '200 OK · Set-Cookie: HttpOnly'],
    },
    {
      id: 'configuration-files',
      title: 'Configuration Files',
      description:
        'Submit application or server configuration files to review potentially insecure settings.',
      icon: inputConfigFile,
      snippetType: 'code',
      snippetFirstLineTone: 'blue',
      snippetLines: ['tls_min_version: "1.3"', 'debug_mode: false'],
    },
  ],
};

export const HOW_IT_WORKS_SECTION = {
  id: 'how-it-works',
  eyebrow: 'THE WORKFLOW',
  title: 'From submission to security insights.',
  subtitle:
    "Security assessment doesn't have to be complicated. WebSentry organizes the process into a few straightforward steps.",
  ctaLabel: 'Start Your First Assessment',
  steps: [
    {
      number: '01',
      title: 'Submit Your Input',
      description:
        'Provide an authorized website URL or upload the relevant source code, dependency, API, HTTP traffic or configuration files.',
      icon: step01Submit,
    },
    {
      number: '02',
      title: 'Select the Assessment',
      description:
        'Choose the relevant security assessment based on the input provided.',
      icon: capConfigAudit,
    },
    {
      number: '03',
      title: 'Run the Security Analysis',
      description:
        'WebSentry integrates the appropriate security testing tools to analyse the submitted input.',
      icon: step03Run,
    },
    {
      number: '04',
      title: 'Review the Findings',
      description:
        'Identified issues are organized by severity and presented with descriptions and relevant details.',
      icon: step04Review,
    },
    {
      number: '05',
      title: 'Understand and Remediate',
      description:
        'Review recommended remediation steps and use the consolidated report to address identified weaknesses.',
      icon: step05Remediate,
    },
  ],
};

export const FINDINGS_SECTION = {
  id: 'findings',
  eyebrow: 'ACTIONABLE SECURITY INSIGHTS',
  titleLines: ["Don't just identify", 'vulnerabilities.', 'Understand them.'],
  description:
    'Finding a vulnerability is only the first step. Understanding its severity, the affected component and the appropriate remediation is what makes an assessment useful. WebSentry organizes identified issues into a centralized findings interface, helping users review security concerns and prioritize their next steps.',
  highlights: [
    'Severity-based classification',
    'Detailed vulnerability descriptions',
    'Assessment source identification',
    'Affected component information',
    'Remediation recommendations',
    'Consolidated security reporting',
  ],
  preview: {
    title: 'Centralized Vulnerability Findings',
    subtitle: 'Illustrative interface example',
    filterPills: [
      { label: 'Critical', variant: 'critical' },
      { label: 'High', variant: 'high' },
      { label: 'Medium', variant: 'medium' },
      { label: 'Low', variant: 'low' },
      { label: 'Informational', variant: 'info' },
    ],
    columns: ['VULNERABILITY', 'SEVERITY', 'SOURCE', 'COMPONENT'],
    rows: [
      {
        vulnerability: 'SQL Injection',
        severity: 'Critical',
        severityVariant: 'critical',
        source: 'DAST',
        component: '/api/v1/search',
      },
      {
        vulnerability: 'Cross-Site Scripting',
        severity: 'High',
        severityVariant: 'high',
        source: 'DAST',
        component: '/profile/bio',
      },
      {
        vulnerability: 'Vulnerable Dependency',
        severity: 'High',
        severityVariant: 'high',
        source: 'SCA',
        component: 'pkg-manifest',
      },
      {
        vulnerability: 'Insecure Configuration',
        severity: 'Medium',
        severityVariant: 'medium',
        source: 'Configuration Audit',
        component: 'server.conf',
      },
    ],
    footerTitle: 'Severity Distribution',
    footerNote: 'Remediation Guidance Attached',
    counts: [
      { label: 'Critical', value: 1, tone: 'critical' },
      { label: 'High', value: 2, tone: 'high' },
      { label: 'Medium', value: 1, tone: 'medium' },
      { label: 'Low', value: 0, tone: 'low' },
      { label: 'Info', value: 0, tone: 'info' },
    ],
  },
};

export const WHY_WEBSENTRY_SECTION = {
  id: 'why-websentry',
  eyebrow: 'THE WEBSENTRY APPROACH',
  title: 'More clarity. Less fragmentation.',
  subtitle:
    'Security tools are useful individually, but managing their findings separately can make the assessment process harder to follow. WebSentry focuses on bringing the process together.',
  cards: [
    {
      id: 'unified',
      title: 'Unified Security Assessment',
      description:
        'Bring multiple security testing approaches together within a single platform instead of managing separate assessment environments.',
      icon: whyUnified,
    },
    {
      id: 'centralized',
      title: 'Centralized Findings',
      description:
        'Access vulnerability information from different assessment modules through one organized interface.',
      icon: whyCentralized,
    },
    {
      id: 'recommendations',
      title: 'Actionable Recommendations',
      description:
        'Understand what was identified, why it matters and what steps can be taken to address it.',
      icon: whyRecommendations,
    },
    {
      id: 'history-reporting',
      title: 'Assessment History & Reporting',
      description:
        'Keep track of previous assessments and access consolidated reports for reviewing security findings.',
      icon: whyHistoryReports,
    },
  ],
};

export const SECURITY_SECTION = {
  id: 'security',
  heroIcon: securityShieldHero,
  eyebrow: 'SECURITY BY DESIGN',
  titleLines: ['Responsible testing starts', 'with responsible access.'],
  description:
    'WebSentry is designed for educational, development and authorized security-testing environments. We recognize that security assessment tools must be used responsibly, with proper safeguards in place. The platform incorporates security measures to protect both the assessment process and the system itself.',
  callout:
    'WebSentry is intended to support responsible security assessment, not unauthorized access or exploitation.',
  safeguards: [
    {
      id: 'auth',
      title: 'User Authentication',
      description:
        'Verifies user identity before granting access to assessment workspaces.',
      icon: securityAuth,
    },
    {
      id: 'access-control',
      title: 'Access Control',
      description:
        'Isolates assessment sessions, findings, and reports per authorized user.',
      icon: securityAccessControl,
    },
    {
      id: 'input-validation',
      title: 'Input Validation',
      description:
        'Sanitizes submitted URLs, payloads, and parameters before processing.',
      icon: securityInputValidation,
    },
    {
      id: 'safe-file',
      title: 'Safe File Handling',
      description:
        'Inspects uploaded archives and manifests within isolated boundaries.',
      icon: securitySafeFile,
    },
    {
      id: 'target-verify',
      title: 'Authorized-Target Verification',
      description:
        'Requires explicit target confirmation prior to running dynamic checks.',
      icon: securityTargetVerify,
    },
    {
      id: 'controlled-scan',
      title: 'Controlled Scan Execution',
      description:
        'Enforces bounded scan profiles and rate limits during analysis.',
      icon: securityControlledScan,
    },
    {
      id: 'activity-logging',
      title: 'Activity Logging',
      description:
        'Maintains an auditable record of assessment submissions and execution events.',
      icon: securityActivityLog,
      fullWidth: true,
    },
  ],
};

// Approved placeholder text for FAQ items 2-8 (not present in Figma).
export const FAQ_PLACEHOLDER_ANSWER =
  'Answer coming soon — detailed FAQ content will be added in a future update.';

export const FAQ_SECTION = {
  id: 'faq',
  eyebrow: 'FREQUENTLY ASKED QUESTIONS',
  title: 'A few things you might want to know.',
  items: [
    {
      id: 'what-is-websentry',
      question: 'What is WebSentry?',
      answer:
        'WebSentry is a multi-input web application security assessment platform that brings different testing approaches together to identify potential vulnerabilities across applications and their supporting components.',
      isPlaceholder: false,
      defaultOpen: true,
    },
    {
      id: 'supported-assessments',
      question: 'What types of assessments does WebSentry support?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'source-code-required',
      question: 'Do I need to upload source code to use WebSentry?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'integrated-tools',
      question: 'Which security tools are integrated into the platform?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'vulnerabilities-presented',
      question: 'How are vulnerabilities presented?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'previous-results',
      question: 'Can I access my previous assessment results?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'unauthorized-testing',
      question: 'Is WebSentry intended for unauthorized testing?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
    {
      id: 'security-report',
      question: 'Can I generate a security report?',
      answer: null,
      isPlaceholder: true,
      defaultOpen: false,
    },
  ],
};

export const FINAL_CTA = {
  id: 'get-started',
  icon: ctaShield,
  titleLines: ['Know your weaknesses.', 'Strengthen your security.'],
  description:
    "A better understanding of your application's security begins with a proper assessment. Bring your inputs together and turn security findings into meaningful next steps.",
  ctaLabel: 'Get Started with WebSentry',
  footnote:
    'Built for developers, security learners and authorized testing environments.',
};

export const FOOTER_COLUMNS = [
  {
    id: 'platform',
    title: 'Platform',
    // Maps to corresponding landing-page sections per Stage B instructions.
    links: [
      { label: 'Dashboard', href: '#dashboard-preview' },
      { label: 'New Assessment', href: '#supported-inputs' },
      { label: 'Assessment History', href: '#why-websentry' },
      { label: 'Reports', href: '#findings' },
    ],
  },
  {
    id: 'explore',
    title: 'Explore',
    links: [
      { label: 'About WebSentry', href: '#about' },
      { label: 'Security Capabilities', href: '#capabilities' },
      { label: 'How It Works', href: '#how-it-works' },
      { label: 'FAQs', href: '#faq' },
    ],
  },
];
