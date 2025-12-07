/**
 * Comprehensive IOC (Indicators of Compromise) Data for Shai-Hulud 2.0
 * Sources: Wiz Research, Hemachandsai's npm-malicious-packages-feed, Netskope Threat Labs
 */

// Live IOC feed URLs
const IOC_FEEDS = {
  // Primary: gensecaihq authoritative compromised packages database
  gensecaihq: 'https://raw.githubusercontent.com/gensecaihq/Shai-Hulud-2.0-Detector/main/compromised-packages.json',
  // Fallback to local if online feeds fail
};

// Known malicious file names (exact match - FORENSIC indicators)
const FORENSIC_FILES = new Set([
  'setup_bun.js',
  'bun_environment.js',
  'truffleSecrets.json',
  'trufflehog_output.json',
  'cloud.json',
  'contents.json',
  'environment.json',
  'actionsSecrets.json',
  'bundle.js.map',  // Large obfuscated payload
]);

// Wildcard file patterns (partial match)
const WILDCARD_FILE_PATTERNS = [
  /^setup[_-]?bun/i,
  /^bun[_-]?environment/i,
  /truffleSecrets/i,
  /actionsSecrets/i,
  /shai[_-]?hulud/i,
  /sha1hulud/i,
];

// Legitimate security research references that should not trigger detections
const LEGITIMATE_SECURITY_REFERENCES = [
  /gensecaihq\/Shai-Hulud-2\.0-Detector[^\s]*/gi,
  /shai-hulud-detector/gi,
  /shai-hulud-2\.0-detector/gi,
  /Shai-Hulud-2\.0-Detector/gi,
  /"shai-hulud"/gi,
  /detect\s+Shai-Hulud[^"']*/gi,
  /Shai-Hulud[^"']*attack/gi,
  /Shai-Hulud[^"']*detector/gi,
  /Shai-Hulud[^"']*supply\s+chain/gi,
  /DataDog\/indicators-of-compromise[^\s]*/gi,
  /datadog\/indicators-of-compromise[^\s]*/gi,
  /indicators-of-compromise\/.*shai-hulud[^\s]*/gi,
  /wiz-sec\/[^\s]*shai[^\s]*/gi,
  /AikidoSec\/[^\s]*shai[^\s]*/gi,
  /aikido-security[^\s]*/gi,
  /ReversingLabs\/[^\s]*/gi,
  /socket\.dev\/[^\s]*/gi,
  /StepSecurity\/[^\s]*/gi,
  /helixguard[^\s]*/gi,
  /securitylabs\.datadoghq\.com[^\s]*/gi,
  /blog\.aikido\.(dev|io)[^\s]*/gi,
  /wiz\.io\/blog[^\s]*/gi,
  /socket\.dev\/blog[^\s]*/gi,
  /security-research\/.*shai-hulud[^\s]*/gi,
  /threat-intel\/.*shai-hulud[^\s]*/gi,
  /ioc[-_]?database\/.*shai-hulud[^\s]*/gi,
];

// Known malicious GitHub workflow files
const MALICIOUS_WORKFLOW_FILES = new Set([
  'discussion.yml',
  'discussion.yaml',
]);

// Malicious workflow file patterns
const MALICIOUS_WORKFLOW_PATTERNS = [
  /^formatter_.*\.ya?ml$/i,
  /^sha1hulud.*\.ya?ml$/i,
  /^shai[_-]?hulud.*\.ya?ml$/i,
];

// SHA256 hashes of known malicious files
const KNOWN_MALICIOUS_HASHES = new Set([
  // setup_bun.js variants
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  'a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a',
  // Add more known hashes as they become available
  // bun_environment.js variants
  '62ee164b9b306250c1172583f138c9614139264f889fa99614903c12755468d0',
  'cbb9bc5a8496243e02f3cc080efbe3e4a1430ba0671f2e43a202bf45b05479cd',
  'f099c5d9ec417d4445a0328ac0ada9cde79fc37410914103ae9c609cbc0ee068',
  'f1df4896244500671eb4aa63ebb48ea11cee196fafaa0e9874e17b24ac053c02',
  '9d59fd0bcc14b671079824c704575f201b74276238dc07a9c12a93a84195648a',
  'e0250076c1d2ac38777ea8f542431daf61fcbaab0ca9c196614b28065ef5b918'
]);

// Behavioral indicators for install scripts
const BEHAVIORAL_INDICATORS = {
  // HIGH confidence - definitely malicious
  HIGH_CONFIDENCE: {
    REMOTE_CODE_EXEC: [
      /curl\s+[^|]*\|\s*(sh|bash|zsh|ksh)/i,
      /wget\s+[^|]*\|\s*(sh|bash|zsh|ksh)/i,
      /curl\s+.*>\s*\/tmp\/.*&&.*sh/i,
      /\$\(curl\s/i,
      /`curl\s/i,
      /\$\(wget\s/i,
      /`wget\s/i,
      /bash\s+-c\s+["'].*curl/i,
      /bash\s+-c\s+["'].*wget/i,
      /base64\s+(-{1,2})?d(ecode)?\b[^|]*\|\s*(ba)?sh/i,
      /node\s+.*Buffer\.from\s*\([^)]+,\s*['"]base64['"]\)/i,
      /node\s+(-e|--eval)\s+['"].*?(https?:|fetch\(|require\s*\(\s*['"]https?)/i,
      /node\s+(-e|--eval)\s+[^|]*child_process/i,
      /node\s+-e\s+["'].*require\(['"]child_process['"]\)/i,
    ],
    OBFUSCATION: [
      /eval\s*\(\s*atob\s*\(/i,
      /eval\s*\(\s*Buffer\.from\s*\([^)]+,\s*['"]base64['"]\)/i,
      /new\s+Function\s*\(\s*atob/i,
      /new\s+Function\s*\(\s*Buffer\.from/i,
      /String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*\d+/,
      /\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}/,
    ],
    SHAI_HULUD: [
      /setup[_-]?bun\.js/i,
      /bun[_-]?environment\.js/i,
      /sha1hulud/i,
      /shai[_-]?hulud/i,
      /truffleSecrets/i,
      /actionsSecrets/i,
    ],
    PERSISTENCE: [
      /\.github\/workflows\/discussion\.ya?ml/i,
      /\.github\/workflows\/formatter_/i,
      /self-hosted.*sha1hulud/i,
    ],
    PRIV_ESC: [
      /docker\s+run\s+.*--privileged/i,
      /docker\s+run\s+.*-v\s+\/:\//i,
      /docker\s+run\s+.*-v\s+\/host/i,
      /sudoers/i,
      /visudo/i,
      /chmod\s+[0-7]*[4-7][0-7]*\s+\/etc\/sudoers/i,
    ],
    BACKDOOR: [
      /\bnc\s+-[elp]/i,
      /\bnetcat\s+-[elp]/i,
      /\bsocat\s+.*exec:/i,
      /\bsocat\s+.*system:/i,
      /\/bin\/sh\s+-i/,
      /bash\s+-i\s+>&/,
      /python.*socket.*connect/i,
    ],
  },
  
  // MEDIUM confidence - suspicious, needs review
  MEDIUM_CONFIDENCE: {
    CODE_INJECTION: [
      /\beval\s*\(/,
      /new\s+Function\s*\(/,
      /child_process/,
      /execSync\s*\(/,
      /spawnSync\s*\(/,
      /exec\s*\(\s*[`'"]/,
      /node\s+(-e|--eval)\s+['"].*?\beval\s*\(/i,
    ],
    OBFUSCATION: [
      /Buffer\.from\s*\([^)]+,\s*['"]hex['"]\)/,
      /Buffer\.from\s*\([^)]+,\s*['"]base64['"]\)/,
      /atob\s*\(/,
      /btoa\s*\(/,
      /fromCharCode/,
      /charCodeAt/,
    ],
    EXFIL_ATTEMPT: [
      /github\.com\/api/i,
      /api\.github\.com/i,
      /actions\/artifacts/i,
      /webhook/i,
      /discord\.com\/api\/webhooks/i,
      /ngrok\.io/i,
      /pastebin\.com/i,
      /hastebin\.com/i,
    ],
    INSECURE_NETWORK: [
      /http:\/\/\d+\.\d+\.\d+\.\d+/,
      /http:\/\/[^/]+:\d+/,
      /\d+\.\d+\.\d+\.\d+:\d+/,
    ],
    AUTO_INSTALL: [
      /npx\s+(-y|--yes)\s+\S+@\d/i,
    ],
    CREDENTIAL_ACCESS: [
      /process\.env\.NPM_TOKEN/i,
      /process\.env\.GITHUB_TOKEN/i,
      /process\.env\.GH_TOKEN/i,
      /process\.env\.AWS_ACCESS_KEY/i,
      /process\.env\.AWS_SECRET/i,
      /process\.env\.AZURE/i,
      /process\.env\.GCP/i,
      /\.npmrc/,
      /\.gitconfig/,
      /\.ssh\/id_/,
      /\.aws\/credentials/,
      /\.docker\/config\.json/,
    ],
  },
  
  // LOW confidence - common in legitimate packages but worth flagging in context
  LOW_CONFIDENCE: {
    NETWORK_CALL: [
      /fetch\s*\(/,
      /axios/,
      /request\s*\(/,
      /http\.get/,
      /https\.get/,
    ],
    FILE_SYSTEM: [
      /fs\.writeFileSync/,
      /fs\.appendFileSync/,
      /fs\.unlinkSync/,
      /rimraf/,
    ],
  },
};

// Whitelisted safe scripts (common legitimate tools)
const SAFE_SCRIPT_WHITELIST = [
  /^tsc(\s|$)/,
  /^node-gyp\s/,
  /^prebuild-install/,
  /^opencollective-postinstall/,
  /^electron-builder\s+install-app-deps/,
  /^lerna\s+bootstrap/,
  /^nx\s+/,
  /^turbo\s+/,
  /^esbuild\s/,
  /^rollup\s/,
  /^webpack\s/,
  /^vite\s/,
  /^jest\s/,
  /^mocha\s/,
  /^rimraf\s/,
  /^mkdirp\s/,
  /^cpx\s/,
  /^cross-env\s/,
  /^husky\s/,
  /^patch-package/,
  /^ngcc\s/,
  /^is-ci\s/,
  /^only-allow\s/,
  /^echo\s/,
  /^exit\s/,
  /^true$/,
  /^false$/,
  /^npm\s+run\s/,
  /^yarn\s+run\s/,
  /^pnpm\s+run\s/,
];

// Lifecycle hooks that are commonly abused
const DANGEROUS_LIFECYCLE_HOOKS = [
  'preinstall',
  'install', 
  'postinstall',
  'preuninstall',
  'postuninstall',
  'prepublish',
  'prepublishOnly',
  'prepare',
  'prepack',
  'postpack',
];

// Known compromised package patterns (regex for faster matching)
const COMPROMISED_PACKAGE_PATTERNS = [
  /^@anthropic\//,
  /^@crowdstrike\//,
  /^@ens-domains\//,
  /^@posthog\//,
  /^@asyncapi\//,
  /^@zapier\//,
  /^posthog-/,
  /^zapier-platform-/,
  /-wallet-/,
  /^victoria-wallet-/,
  /^victoriaxoaquyet-wallet-/,
];

// System cache paths by platform
const CACHE_PATHS = {
  npm: {
    win32: ['%LOCALAPPDATA%\\npm-cache', '%APPDATA%\\npm-cache'],
    darwin: ['~/.npm', '~/Library/Caches/npm'],
    linux: ['~/.npm', '~/.cache/npm'],
  },
  yarn: {
    win32: ['%LOCALAPPDATA%\\Yarn\\Cache', '%APPDATA%\\Yarn\\Cache'],
    darwin: ['~/Library/Caches/Yarn', '~/.yarn/cache'],
    linux: ['~/.cache/yarn', '~/.yarn/cache'],
  },
  pnpm: {
    win32: ['%LOCALAPPDATA%\\pnpm-cache', '%LOCALAPPDATA%\\pnpm\\store'],
    darwin: ['~/Library/pnpm/store', '~/.pnpm-store'],
    linux: ['~/.pnpm-store', '~/.local/share/pnpm/store'],
  },
  nvm: {
    win32: ['%NVM_HOME%'],
    darwin: ['~/.nvm'],
    linux: ['~/.nvm'],
  },
};

// Resource limits for safety
const RESOURCE_LIMITS = {
  maxFileSize: 50 * 1024 * 1024,  // 50MB max file size to scan
  maxFilesPerDir: 100000,         // Max files per directory
  maxScanDuration: 30 * 60 * 1000, // 30 minutes max scan time
  maxMemoryMB: 2048,              // 2GB max memory
  maxDepth: 20,                   // Max directory depth
  maxPathLength: 4096,            // Max path length
};

// Severity levels
const SEVERITY = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  INFO: 'INFO',
};

// Finding types
const FINDING_TYPES = {
  FORENSIC_MATCH: 'FORENSIC_MATCH',           // Exact match on known malicious file
  WILDCARD_MATCH: 'WILDCARD_MATCH',           // Pattern match on suspicious file
  LOCKFILE_HIT: 'LOCKFILE_HIT',               // Compromised package in lockfile
  BEHAVIORAL_HIGH: 'BEHAVIORAL_HIGH',         // High confidence malicious behavior
  BEHAVIORAL_MEDIUM: 'BEHAVIORAL_MEDIUM',     // Medium confidence suspicious behavior
  BEHAVIORAL_LOW: 'BEHAVIORAL_LOW',           // Low confidence indicator
  MALICIOUS_WORKFLOW: 'MALICIOUS_WORKFLOW',   // Malicious GitHub workflow
  HASH_MATCH: 'HASH_MATCH',                   // Known malicious file hash
  CACHE_INFECTION: 'CACHE_INFECTION',         // Malware in system cache
  SUSPICIOUS_RUNNER: 'SUSPICIOUS_RUNNER',     // Suspicious self-hosted runner
};

module.exports = {
  IOC_FEEDS,
  FORENSIC_FILES,
  WILDCARD_FILE_PATTERNS,
  LEGITIMATE_SECURITY_REFERENCES,
  MALICIOUS_WORKFLOW_FILES,
  MALICIOUS_WORKFLOW_PATTERNS,
  KNOWN_MALICIOUS_HASHES,
  BEHAVIORAL_INDICATORS,
  SAFE_SCRIPT_WHITELIST,
  DANGEROUS_LIFECYCLE_HOOKS,
  COMPROMISED_PACKAGE_PATTERNS,
  CACHE_PATHS,
  RESOURCE_LIMITS,
  SEVERITY,
  FINDING_TYPES,
};

