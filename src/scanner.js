#!/usr/bin/env node

/**
 * Shai-Hulud 2.0 High-Precision Scanner (Optimized)
 * 
 * Advanced forensic auditing tool for detecting Shai-Hulud 2.0 npm supply chain attacks.
 * Features:
 * - Dynamic IOC fetching from gensecaihq authoritative database
 * - Parallel async directory scanning for maximum speed
 * - Pre-compiled regex patterns and fast string matching
 * - Behavioral heuristics for install script analysis
 * - File hash verification against known malicious hashes
 * - System cache scanning (npm, yarn, pnpm, nvm)
 * - Monorepo and workspace support
 * - SARIF output for CI/CD integration
 * - Graceful shutdown with partial reports
 * 
 * Sources: 
 * - https://www.netskope.com/blog/shai-hulud-2-0-aggressive-automated-one-of-fastest-spreading-npm-supply-chain-attacks-ever-observed
 * - https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack-on-npm-ecosystem
 * - https://github.com/gensecaihq/Shai-Hulud-2.0-Detector
 */

const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const os = require('os');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

// Parallel scan configuration
const PARALLEL_BATCH_SIZE = 64;  // Number of directories to scan in parallel
const MAX_CONCURRENT_READS = 32; // Max concurrent file reads

// Import modules
const { findLockfiles, parseLockfile, parsePackageJson } = require('./lockfile-parsers');
const { findWorkspacePackages, findAllPackageJsonDirs } = require('./workspace-scanner');
const { fetchAllIOCs } = require('./ioc-fetcher');
const { analyzePackageScripts, analyzeSourceFile, detectObfuscation } = require('./behavioral-analyzer');
const {
  initScanResources,
  incrementFilesScanned,
  isPathSafe,
  isFileSafe,
  calculateFileHash,
  sanitizeForCSV,
  redactSensitive,
} = require('./security-utils');
const {
  FORENSIC_FILES,
  WILDCARD_FILE_PATTERNS,
  MALICIOUS_WORKFLOW_FILES,
  MALICIOUS_WORKFLOW_PATTERNS,
  KNOWN_MALICIOUS_HASHES,
  COMPROMISED_PACKAGE_PATTERNS,
  CACHE_PATHS,
  SEVERITY,
  FINDING_TYPES,
  LEGITIMATE_SECURITY_REFERENCES,
} = require('./ioc-data');
// Static COMPROMISED_PACKAGES removed - using dynamic IOC data only

// ANSI color codes
const colors = {
  reset: '\x1b[0m',
  bright: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
};

// Pre-compile regex patterns for faster matching
const JS_FILE_REGEX = /\.(js|mjs|cjs)$/;
const YAML_FILE_REGEX = /\.ya?ml$/i;

// Fast string prefixes for quick rejection before regex (optimization)
const SECURITY_REF_QUICK_CHECKS = [
  'gensecaihq', 'shai-hulud', 'Shai-Hulud', 'DataDog', 'datadog', 
  'wiz-sec', 'AikidoSec', 'aikido', 'ReversingLabs', 'socket.dev',
  'StepSecurity', 'helixguard', 'securitylabs', 'blog.aikido',
  'security-research', 'threat-intel', 'ioc'
];

// Basic allowlist check to reduce false positives from legitimate research references
function isLegitimateSecurityReference(text = '') {
  // Quick rejection: check if any prefix exists before running regex
  let hasPrefix = false;
  for (let i = 0; i < SECURITY_REF_QUICK_CHECKS.length; i++) {
    if (text.indexOf(SECURITY_REF_QUICK_CHECKS[i]) !== -1) {
      hasPrefix = true;
      break;
    }
  }
  if (!hasPrefix) return false;
  
  // Full regex check only if quick check passed
  return LEGITIMATE_SECURITY_REFERENCES.some(pattern => pattern.test(text));
}

// ASCII Banner
const banner = `
${colors.cyan}╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                                 ║
║   ${colors.yellow}███████╗██╗  ██╗ █████╗ ██╗    ██╗  ██╗██╗   ██╗██╗     ██╗   ██╗██████╗${colors.cyan}      ║
║   ${colors.yellow}██╔════╝██║  ██║██╔══██╗██║    ██║  ██║██║   ██║██║     ██║   ██║██╔══██╗${colors.cyan}     ║
║   ${colors.yellow}███████╗███████║███████║██║    ███████║██║   ██║██║     ██║   ██║██║  ██║${colors.cyan}     ║
║   ${colors.yellow}╚════██║██╔══██║██╔══██║██║    ██╔══██║██║   ██║██║     ██║   ██║██║  ██║${colors.cyan}     ║
║   ${colors.yellow}███████║██║  ██║██║  ██║██║    ██║  ██║╚██████╔╝███████╗╚██████╔╝██████╔╝${colors.cyan}     ║
║   ${colors.yellow}╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝    ╚═╝  ╚═╝ ╚═════╝ ╚══════╝ ╚═════╝ ╚═════╝${colors.cyan}      ║
║                                                                                 ║
║              ${colors.white}v2.0 High-Precision Supply Chain Attack Scanner${colors.cyan}                ║
║                      ${colors.dim}Security Hardened • Zero Dependencies${colors.cyan}${colors.reset}${colors.cyan}                ║
║                                                                                 ║
╚═══════════════════════════════════════════════════════════════════════════════╝${colors.reset}
`;

// Global state for graceful shutdown
let isShuttingDown = false;
let partialFindings = [];
let scanOptions = {};

// Default directories to skip during traversal (hoisted for performance)
const DEFAULT_SKIP_DIRS = new Set([
  '.git', '.cache', '.svn', '.hg',           // VCS
  'dist', 'build', 'out', '.output',         // Build outputs
  '.next', '.nuxt', '.svelte-kit',           // Framework build dirs
  '.turbo', '.parcel-cache', '.vite',        // Build tool caches
  'coverage', '__pycache__', '.pytest_cache' // Test/Python caches
]);

// Graceful shutdown handler
function setupGracefulShutdown() {
  const shutdown = async (signal) => {
    if (isShuttingDown) return;
    isShuttingDown = true;
    
    console.log(`\n${colors.yellow}⚠ Received ${signal}, generating partial report...${colors.reset}`);
    
    if (partialFindings.length > 0) {
      const partialReport = {
        partial: true,
        reason: signal,
        timestamp: new Date().toISOString(),
        findings: partialFindings,
      };
      
      const reportPath = 'shai-hulud-partial-report.json';
      fs.writeFileSync(reportPath, JSON.stringify(partialReport, null, 2));
      console.log(`${colors.green}✓ Partial report saved to ${reportPath}${colors.reset}`);
    }
    
    process.exit(0);
  };
  
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

/**
 * Get expanded cache paths for current platform
 */
function getSystemCachePaths() {
  const platform = process.platform;
  const paths = [];
  const homeDir = os.homedir();
  
  for (const [manager, platformPaths] of Object.entries(CACHE_PATHS)) {
    const managerPaths = platformPaths[platform] || platformPaths.linux || [];
    for (let p of managerPaths) {
      // Expand environment variables and home directory
      p = p.replace(/^~/, homeDir);
      p = p.replace(/%([^%]+)%/g, (_, name) => process.env[name] || '');
      p = p.replace(/\$([A-Z_]+)/g, (_, name) => process.env[name] || '');
      
      if (fs.existsSync(p)) {
        paths.push({ path: p, manager });
      }
    }
  }
  
  return paths;
}

/**
 * Check if package name matches compromised patterns
 * @param {string} packageName - Package name to check
 * @param {string} version - Package version (optional)
 * @param {Object} iocData - Dynamic IOC data from fetcher
 * @returns {Object|boolean} Match result with details or false
 */
function isCompromisedPackage(packageName, version, iocData) {
  // Check dynamic IOCs with version matching (primary source)
  if (iocData && iocData.packages && iocData.packages.has(packageName)) {
    const details = iocData.packageDetails ? iocData.packageDetails.get(packageName) : null;
    if (details && details.affectedVersions && details.affectedVersions.length > 0 && version) {
      // Check if the installed version matches any affected version
      if (details.affectedVersions.includes(version)) {
        return { match: true, source: 'dynamic', severity: details.severity, affectedVersions: details.affectedVersions };
      }
      // Package is known but this version may be clean
      return false;
    }
    // No version info, flag as compromised
    return { match: true, source: 'dynamic', severity: details?.severity || 'critical' };
  }
  
  // Check pattern matches (fallback for typosquatting variants)
  for (const pattern of COMPROMISED_PACKAGE_PATTERNS) {
    if (pattern.test(packageName)) {
      return { match: true, source: 'pattern', pattern: pattern.toString() };
    }
  }
  
  return false;
}

// Dynamic indicators loaded from remote source
let dynamicIndicators = {
  maliciousFiles: new Set(),
  maliciousWorkflows: [],
  fileHashes: {},
  gitHubIndicators: {},
  runnerPaths: [],
  credentialPaths: [],
};

/**
 * Initialize dynamic indicators from IOC data
 */
function initDynamicIndicators(indicators) {
  if (!indicators) return;
  
  // Malicious files
  if (indicators.maliciousFiles) {
    dynamicIndicators.maliciousFiles = new Set(indicators.maliciousFiles);
  }
  
  // Malicious workflows (convert to regex patterns)
  if (indicators.maliciousWorkflows) {
    dynamicIndicators.maliciousWorkflows = indicators.maliciousWorkflows.map(wf => {
      if (wf.includes('*')) {
        // Convert glob to regex
        const pattern = wf.replace(/\./g, '\\.').replace(/\*/g, '.*');
        return new RegExp(pattern.replace('.github/workflows/', ''), 'i');
      }
      return wf.replace('.github/workflows/', '');
    });
  }
  
  // File hashes
  if (indicators.fileHashes) {
    dynamicIndicators.fileHashes = indicators.fileHashes;
  }
  
  // GitHub indicators
  if (indicators.gitHubIndicators) {
    dynamicIndicators.gitHubIndicators = indicators.gitHubIndicators;
  }
  
  // Runner and credential paths
  if (indicators.runnerPaths) {
    dynamicIndicators.runnerPaths = indicators.runnerPaths;
  }
  if (indicators.credentialPaths) {
    dynamicIndicators.credentialPaths = indicators.credentialPaths;
  }
}

/**
 * Check for forensic file matches (static + dynamic)
 */
function checkForensicMatch(filename) {
  // Static exact match
  if (FORENSIC_FILES.has(filename)) {
    return { match: true, type: 'exact', source: 'static' };
  }
  
  // Dynamic exact match from remote IOCs
  if (dynamicIndicators.maliciousFiles.has(filename)) {
    return { match: true, type: 'exact', source: 'dynamic' };
  }
  
  // Wildcard match
  for (const pattern of WILDCARD_FILE_PATTERNS) {
    if (pattern.test(filename)) {
      return { match: true, type: 'wildcard', pattern: pattern.toString() };
    }
  }
  
  return { match: false };
}

/**
 * Check file hash against known malicious hashes (static + dynamic)
 */
function checkMaliciousHash(hash, filename) {
  // Static hash check
  if (KNOWN_MALICIOUS_HASHES.has(hash)) {
    return { match: true, source: 'static' };
  }
  
  // Dynamic hash check from remote IOCs
  if (dynamicIndicators.fileHashes) {
    for (const [file, hashes] of Object.entries(dynamicIndicators.fileHashes)) {
      if (hashes.sha256) {
        const sha256List = Array.isArray(hashes.sha256) ? hashes.sha256 : [hashes.sha256];
        if (sha256List.includes(hash)) {
          return { match: true, source: 'dynamic', matchedFile: file };
        }
      }
    }
  }
  
  return { match: false };
}

/**
 * Check for malicious workflow files (static + dynamic)
 */
function checkMaliciousWorkflow(filename) {
  // Static exact match
  if (MALICIOUS_WORKFLOW_FILES.has(filename)) {
    return { match: true, type: 'exact', source: 'static' };
  }
  
  // Dynamic workflow match
  for (const wf of dynamicIndicators.maliciousWorkflows) {
    if (typeof wf === 'string') {
      if (filename === wf) {
        return { match: true, type: 'exact', source: 'dynamic' };
      }
    } else if (wf instanceof RegExp) {
      if (wf.test(filename)) {
        return { match: true, type: 'pattern', pattern: wf.toString(), source: 'dynamic' };
      }
    }
  }
  
  // Static pattern match
  for (const pattern of MALICIOUS_WORKFLOW_PATTERNS) {
    if (pattern.test(filename)) {
      return { match: true, type: 'pattern', pattern: pattern.toString(), source: 'static' };
    }
  }
  
  return { match: false };
}

/**
 * Check workflow content for GitHub indicators from dynamic IOCs
 */
function checkGitHubIndicators(content) {
  const findings = [];
  const gi = dynamicIndicators.gitHubIndicators;
  
  if (!gi || Object.keys(gi).length === 0) return findings;
  
  // Check for runner name pattern
  if (gi.runnerName && new RegExp(gi.runnerName, 'i').test(content)) {
    findings.push({
      indicator: 'runnerName',
      value: gi.runnerName,
      message: `Suspicious runner name "${gi.runnerName}" detected`,
    });
  }
  
  // Check for repo description pattern
  if (gi.repoDescription && content.includes(gi.repoDescription)) {
    findings.push({
      indicator: 'repoDescription',
      value: gi.repoDescription,
      message: `Known malicious repo description pattern detected`,
    });
  }
  
  // Check for workflow trigger pattern
  if (gi.workflowTrigger && content.includes(gi.workflowTrigger)) {
    findings.push({
      indicator: 'workflowTrigger',
      value: gi.workflowTrigger,
      message: `Suspicious workflow trigger "${gi.workflowTrigger}" detected`,
    });
  }
  
  return findings;
}

/**
 * Scan a directory recursively (async parallel optimized)
 */
async function scanDirectory(startDir, options = {}, iocData = null, rootDir = null) {
  const {
    maxDepth = Infinity,
    deep = true,
    verbose = false,
    scanCache = false,
  } = options;
  
  rootDir = rootDir || startDir;
  const findings = [];
  const ignoreDirs = options.ignoreDirs || [];
  const skipDirsSet = new Set([...DEFAULT_SKIP_DIRS, ...ignoreDirs]);
  
  // Use async BFS with batched parallel processing
  let currentLevel = [{ dir: startDir, depth: 0 }];
  
  while (currentLevel.length && !isShuttingDown) {
    const nextLevel = [];
    
    // Process directories in parallel batches
    for (let i = 0; i < currentLevel.length; i += PARALLEL_BATCH_SIZE) {
      if (isShuttingDown) break;
      
      const batch = currentLevel.slice(i, i + PARALLEL_BATCH_SIZE);
      const batchPromises = batch.map(({ dir, depth }) => 
        processSingleDirectory(dir, depth, maxDepth, rootDir, skipDirsSet, deep, verbose, scanCache, iocData, findings, nextLevel)
      );
      
      await Promise.all(batchPromises);
    }
    
    currentLevel = nextLevel;
  }
  
  partialFindings.push(...findings);
  return findings;
}

/**
 * Process a single directory (optimized for parallel execution)
 */
async function processSingleDirectory(dir, depth, maxDepth, rootDir, skipDirsSet, deep, verbose, scanCache, iocData, findings, nextLevel) {
  if (depth > maxDepth || isShuttingDown) return;
  
  const pathCheck = isPathSafe(dir, rootDir);
  if (!pathCheck.safe) {
    if (verbose) {
      console.log(`${colors.dim}Skipping unsafe path: ${dir} (${pathCheck.reason})${colors.reset}`);
    }
    return;
  }
  
  if (verbose) {
    console.log(`${colors.dim}Scanning: ${dir}${colors.reset}`);
  }
  
  // Scan lockfiles in this directory (sync for simplicity, usually few files)
  const lockfiles = findLockfiles(dir);
  for (const lockfile of lockfiles) {
    if (verbose) {
      console.log(`${colors.dim}  Parsing: ${lockfile.path}${colors.reset}`);
    }
    const parsed = parseLockfile(lockfile.path, lockfile.type);
    
    // Check for compromised packages
    if (parsed.dependencies) {
      const depEntries = Object.entries(parsed.dependencies);
      for (let i = 0; i < depEntries.length; i++) {
        const [name, info] = depEntries[i];
        const version = info.version || 'unknown';
        const compromised = isCompromisedPackage(name, version, iocData);
        if (compromised && compromised.match) {
          if (verbose) {
            console.log(`${colors.red}  [!] Compromised package: ${name}@${version}${colors.reset}`);
          }
          findings.push({
            type: FINDING_TYPES.LOCKFILE_HIT,
            severity: compromised.severity === 'high' ? SEVERITY.HIGH : SEVERITY.CRITICAL,
            package: name,
            version,
            file: lockfile.path,
            lockfileType: lockfile.type,
            location: scanCache ? 'cache' : 'project',
            message: `Compromised package "${name}@${version}" found in ${lockfile.type}`,
            indicators: ['LOCKFILE_HIT', 'COMPROMISED_PACKAGE'],
            source: compromised.source,
            affectedVersions: compromised.affectedVersions,
          });
        }
      }
    }
    
    // Check for suspicious scripts in package.json
    if (lockfile.type === 'package.json' && parsed.scripts) {
      const scriptFindings = analyzePackageScripts(parsed.scripts, lockfile.path);
      for (let i = 0; i < scriptFindings.length; i++) {
        findings.push(scriptFindings[i]);
      }
    }
  }
  
  // Read directory entries
  let entries;
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch (error) {
    if (verbose) {
      console.log(`${colors.dim}Error reading ${dir}: ${error.message}${colors.reset}`);
    }
    return;
  }
  
  // Separate directories and files for optimized processing
  const dirs = [];
  const files = [];
  const jsFiles = [];
  
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.isDirectory()) {
      dirs.push(entry);
    } else {
      files.push(entry);
      if (deep && JS_FILE_REGEX.test(entry.name)) {
        jsFiles.push(entry);
      }
    }
  }
  
  // Process directories
  for (let i = 0; i < dirs.length; i++) {
    const entry = dirs[i];
    const entryName = entry.name;
    
    if (skipDirsSet.has(entryName)) continue;
    
    const fullPath = path.join(dir, entryName);
    incrementFilesScanned();
    
    if (entryName === 'node_modules') {
      if (verbose) {
        console.log(`${colors.cyan}  Entering node_modules: ${fullPath}${colors.reset}`);
      }
      if (deep) {
        nextLevel.push({ dir: fullPath, depth: depth + 1 });
      } else {
        const nmFindings = await quickScanNodeModulesAsync(fullPath, rootDir, verbose);
        for (let j = 0; j < nmFindings.length; j++) {
          findings.push(nmFindings[j]);
        }
      }
      continue;
    }
    
    if (entryName === '.github') {
      if (verbose) {
        console.log(`${colors.cyan}  Scanning .github: ${fullPath}${colors.reset}`);
      }
      const ghFindings = await scanGitHubDirAsync(fullPath, rootDir, verbose);
      for (let j = 0; j < ghFindings.length; j++) {
        findings.push(ghFindings[j]);
      }
      continue;
    }
    
    nextLevel.push({ dir: fullPath, depth: depth + 1 });
  }
  
  // Process files in parallel batches
  const filePromises = [];
  for (let i = 0; i < files.length; i++) {
    const entry = files[i];
    const fullPath = path.join(dir, entry.name);
    incrementFilesScanned();
    
    const fileCheck = isFileSafe(fullPath, rootDir);
    if (!fileCheck.safe) {
      if (verbose) {
        console.log(`${colors.dim}Skipping unsafe file: ${fullPath} (${fileCheck.reason})${colors.reset}`);
      }
      continue;
    }
    
    // Check forensic match (fast, sync)
    const forensicMatch = checkForensicMatch(entry.name);
    if (forensicMatch.match && !isLegitimateSecurityReference(fullPath)) {
      if (verbose) {
        console.log(`${colors.red}  [!] Forensic match: ${entry.name}${colors.reset}`);
      }
      const finding = {
        type: forensicMatch.type === 'exact' ? FINDING_TYPES.FORENSIC_MATCH : FINDING_TYPES.WILDCARD_MATCH,
        severity: SEVERITY.CRITICAL,
        file: fullPath,
        filename: entry.name,
        matchType: forensicMatch.type,
        pattern: forensicMatch.pattern,
        message: `Malicious file detected: "${entry.name}"`,
        indicators: [forensicMatch.type === 'exact' ? 'FORENSIC_MATCH' : 'WILDCARD_MATCH'],
      };
      
      // Hash calculation (sync, only for matched files)
      const hash = calculateFileHash(fullPath);
      if (hash) {
        finding.sha256 = hash;
        const hashMatch = checkMaliciousHash(hash, entry.name);
        if (hashMatch.match) {
          finding.type = FINDING_TYPES.HASH_MATCH;
          finding.indicators.push('HASH_MATCH');
          if (hashMatch.matchedFile) {
            finding.matchedFile = hashMatch.matchedFile;
          }
        }
      }
      
      findings.push(finding);
    }
  }
  
  // Process JS files in parallel for deep analysis
  if (deep && jsFiles.length > 0) {
    if (verbose && jsFiles.length > 10) {
      console.log(`${colors.dim}  Analyzing ${jsFiles.length} JS files...${colors.reset}`);
    }
    const jsPromises = [];
    for (let i = 0; i < jsFiles.length; i += MAX_CONCURRENT_READS) {
      const batch = jsFiles.slice(i, i + MAX_CONCURRENT_READS);
      const batchPromises = batch.map(entry => analyzeJsFileAsync(path.join(dir, entry.name), findings, verbose));
      jsPromises.push(Promise.all(batchPromises));
    }
    await Promise.all(jsPromises);
  }
}

/**
 * Analyze JS file asynchronously
 */
async function analyzeJsFileAsync(fullPath, findings, verbose = false) {
  try {
    const content = await fsp.readFile(fullPath, 'utf-8');
    
    const sourceFindings = analyzeSourceFile(content, fullPath);
    for (let i = 0; i < sourceFindings.length; i++) {
      if (verbose) {
        console.log(`${colors.yellow}  [!] Behavioral finding in: ${fullPath}${colors.reset}`);
      }
      findings.push(sourceFindings[i]);
    }
    
    const obfuscation = detectObfuscation(content);
    if (obfuscation && obfuscation.isObfuscated) {
      if (verbose) {
        console.log(`${colors.red}  [!] Obfuscated code: ${fullPath} (score: ${obfuscation.score})${colors.reset}`);
      }
      findings.push({
        type: FINDING_TYPES.BEHAVIORAL_HIGH,
        severity: obfuscation.severity,
        file: fullPath,
        category: 'OBFUSCATION',
        score: obfuscation.score,
        indicators: obfuscation.indicators,
        message: `Heavily obfuscated code detected (score: ${obfuscation.score})`,
      });
    }
  } catch (e) {
    // Ignore read errors
  }
}

/**
 * Quick scan of node_modules for forensic files only (async parallel optimized)
 */
async function quickScanNodeModulesAsync(nodeModulesPath, rootDir, verbose) {
  const findings = [];
  const maxDepth = 5;
  
  if (verbose) {
    console.log(`${colors.dim}  Quick scanning node_modules: ${nodeModulesPath}${colors.reset}`);
  }
  
  let currentLevel = [{ dir: nodeModulesPath, depth: 0 }];
  
  while (currentLevel.length && !isShuttingDown) {
    const nextLevel = [];
    
    // Process in parallel batches
    for (let i = 0; i < currentLevel.length; i += PARALLEL_BATCH_SIZE) {
      const batch = currentLevel.slice(i, i + PARALLEL_BATCH_SIZE);
      
      const batchPromises = batch.map(async ({ dir, depth }) => {
        if (depth > maxDepth) return;
        
        let entries;
        try {
          entries = await fsp.readdir(dir, { withFileTypes: true });
        } catch (error) {
          return;
        }
        
        for (let j = 0; j < entries.length; j++) {
          const entry = entries[j];
          const fullPath = path.join(dir, entry.name);
          incrementFilesScanned();
          
          if (entry.isDirectory()) {
            if (entry.name !== '.git' && entry.name !== '.cache') {
              nextLevel.push({ dir: fullPath, depth: depth + 1 });
            }
          } else {
            const forensicMatch = checkForensicMatch(entry.name);
            if (forensicMatch.match && !isLegitimateSecurityReference(fullPath)) {
              if (verbose) {
                console.log(`${colors.red}  [!] Forensic match in node_modules: ${entry.name}${colors.reset}`);
              }
              findings.push({
                type: forensicMatch.type === 'exact' ? FINDING_TYPES.FORENSIC_MATCH : FINDING_TYPES.WILDCARD_MATCH,
                severity: SEVERITY.CRITICAL,
                file: fullPath,
                filename: entry.name,
                matchType: forensicMatch.type,
                message: `Malicious file in node_modules: "${entry.name}"`,
                indicators: [forensicMatch.type === 'exact' ? 'FORENSIC_MATCH' : 'WILDCARD_MATCH'],
              });
            }
          }
        }
      });
      
      await Promise.all(batchPromises);
    }
    
    currentLevel = nextLevel;
  }
  
  return findings;
}

/**
 * Scan .github directory for malicious workflows (async optimized)
 */
async function scanGitHubDirAsync(githubPath, rootDir, verbose) {
  const findings = [];
  const workflowsPath = path.join(githubPath, 'workflows');
  
  try {
    await fsp.access(workflowsPath);
  } catch {
    return findings;
  }
  
  if (verbose) {
    console.log(`${colors.dim}  Scanning workflows: ${workflowsPath}${colors.reset}`);
  }
  
  let entries;
  try {
    entries = await fsp.readdir(workflowsPath, { withFileTypes: true });
  } catch (error) {
    return findings;
  }
  
  // Filter to files only
  const files = entries.filter(e => e.isFile());
  
  if (verbose) {
    console.log(`${colors.dim}  Found ${files.length} workflow files${colors.reset}`);
  }
  
  // Process YAML files in parallel
  const yamlFiles = files.filter(e => YAML_FILE_REGEX.test(e.name));
  
  // Check malicious workflow names (sync, fast)
  for (let i = 0; i < files.length; i++) {
    const entry = files[i];
    const fullPath = path.join(workflowsPath, entry.name);
    incrementFilesScanned();
    
    const workflowMatch = checkMaliciousWorkflow(entry.name);
    if (workflowMatch.match && !isLegitimateSecurityReference(fullPath)) {
      if (verbose) {
        console.log(`${colors.red}  [!] Malicious workflow: ${entry.name}${colors.reset}`);
      }
      findings.push({
        type: FINDING_TYPES.MALICIOUS_WORKFLOW,
        severity: SEVERITY.CRITICAL,
        file: fullPath,
        filename: entry.name,
        matchType: workflowMatch.type,
        message: `Malicious GitHub workflow detected: "${entry.name}"`,
        indicators: ['MALICIOUS_WORKFLOW', 'PERSISTENCE'],
      });
    }
  }
  
  // Analyze YAML content in parallel
  const yamlPromises = yamlFiles.map(async (entry) => {
    const fullPath = path.join(workflowsPath, entry.name);
    
    try {
      const content = await fsp.readFile(fullPath, 'utf-8');
      
      // Check for self-hosted runner abuse (static patterns)
      if (content.indexOf('self-hosted') !== -1) {
        if ((content.indexOf('sha1hulud') !== -1 || content.indexOf('SHA1HULUD') !== -1 || 
             content.indexOf('shai-hulud') !== -1 || content.indexOf('shai_hulud') !== -1) && 
            !isLegitimateSecurityReference(content)) {
          findings.push({
            type: FINDING_TYPES.SUSPICIOUS_RUNNER,
            severity: SEVERITY.CRITICAL,
            file: fullPath,
            filename: entry.name,
            message: 'Suspicious self-hosted runner configuration (SHA1HULUD)',
            indicators: ['SUSPICIOUS_RUNNER', 'SHA1HULUD', 'PERSISTENCE'],
          });
        }
      }
      
      // Check for dynamic GitHub indicators from IOC feed
      const ghIndicatorFindings = checkGitHubIndicators(content);
      for (let j = 0; j < ghIndicatorFindings.length; j++) {
        const ghf = ghIndicatorFindings[j];
        if (!isLegitimateSecurityReference(content)) {
          findings.push({
            type: FINDING_TYPES.SUSPICIOUS_RUNNER,
            severity: SEVERITY.CRITICAL,
            file: fullPath,
            filename: entry.name,
            indicator: ghf.indicator,
            message: ghf.message,
            indicators: ['DYNAMIC_IOC', ghf.indicator.toUpperCase()],
          });
        }
      }
      
      // Check for TruffleHog references (fast string check first)
      if (content.indexOf('trufflehog') !== -1 || content.indexOf('TruffleHog') !== -1 || content.indexOf('Trufflehog') !== -1) {
        findings.push({
          type: FINDING_TYPES.BEHAVIORAL_HIGH,
          severity: SEVERITY.CRITICAL,
          file: fullPath,
          filename: entry.name,
          category: 'TRUFFLEHOG',
          message: 'TruffleHog credential scanning detected in workflow',
          indicators: ['TRUFFLEHOG', 'CREDENTIAL_THEFT'],
        });
      }
      
      // Check for secrets exfiltration
      if (content.indexOf('secrets.') !== -1 && 
          (content.indexOf('curl') !== -1 || content.indexOf('wget') !== -1 || content.indexOf('fetch') !== -1)) {
        if (content.indexOf('upload-artifact') === -1) {
          findings.push({
            type: FINDING_TYPES.BEHAVIORAL_MEDIUM,
            severity: SEVERITY.HIGH,
            file: fullPath,
            filename: entry.name,
            category: 'EXFIL_ATTEMPT',
            message: 'Potential secrets exfiltration in workflow',
            indicators: ['EXFIL_ATTEMPT', 'CREDENTIAL_ACCESS'],
          });
        }
      }
    } catch (e) {
      // Ignore read errors
    }
  });
  
  await Promise.all(yamlPromises);
  
  return findings;
}

/**
 * Scan system caches (async)
 */
async function scanSystemCaches(options, iocData) {
  const { verbose } = options;
  const findings = [];
  
  const cachePaths = getSystemCachePaths();
  
  if (verbose && cachePaths.length > 0) {
    console.log(`\n${colors.bright}Scanning system caches...${colors.reset}`);
  }
  
  // Scan caches in parallel
  const cachePromises = cachePaths.map(async ({ path: cachePath, manager }) => {
    if (verbose) {
      console.log(`  ${colors.dim}${manager}: ${cachePath}${colors.reset}`);
    }
    
    const cacheFindings = await scanDirectory(cachePath, { ...options, scanCache: true }, iocData, cachePath);
    
    // Mark findings as cache infections
    for (let i = 0; i < cacheFindings.length; i++) {
      const finding = cacheFindings[i];
      if (!finding.indicators.includes('CACHE_INFECTION')) {
        finding.indicators.push('CACHE_INFECTION');
      }
      finding.cacheManager = manager;
      finding.cachePath = cachePath;
    }
    
    return cacheFindings;
  });
  
  const allCacheFindings = await Promise.all(cachePromises);
  for (let i = 0; i < allCacheFindings.length; i++) {
    for (let j = 0; j < allCacheFindings[i].length; j++) {
      findings.push(allCacheFindings[i][j]);
    }
  }
  
  return findings;
}

/**
 * Format severity with colors
 */
function formatSeverity(severity, noColor = false) {
  if (noColor) return severity;
  
  switch (severity) {
    case SEVERITY.CRITICAL:
      return `${colors.bgRed}${colors.white} CRITICAL ${colors.reset}`;
    case SEVERITY.HIGH:
      return `${colors.red}${colors.bright}HIGH${colors.reset}`;
    case SEVERITY.MEDIUM:
      return `${colors.yellow}MEDIUM${colors.reset}`;
    case SEVERITY.LOW:
      return `${colors.blue}LOW${colors.reset}`;
    default:
      return severity;
  }
}

/**
 * Generate CSV report
 */
function generateCSVReport(results, outputPath) {
  const headers = [
    'Timestamp',
    'Type',
    'Severity',
    'File',
    'Package',
    'Version',
    'Message',
    'Indicators',
    'Location',
  ];
  
  const rows = [headers.map(h => sanitizeForCSV(h)).join(',')];
  
  for (const finding of results.findings) {
    const row = [
      sanitizeForCSV(results.timestamp),
      sanitizeForCSV(finding.type),
      sanitizeForCSV(finding.severity),
      sanitizeForCSV(redactSensitive(finding.file || '')),
      sanitizeForCSV(finding.package || ''),
      sanitizeForCSV(finding.version || ''),
      sanitizeForCSV(finding.message),
      sanitizeForCSV((finding.indicators || []).join('; ')),
      sanitizeForCSV(finding.location || 'project'),
    ];
    rows.push(row.join(','));
  }
  
  fs.writeFileSync(outputPath, rows.join('\n'));
}

/**
 * Generate SARIF report
 */
function generateSARIFReport(results) {
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'shai-hulud-v2-scanner',
          version: '2.0.0',
          informationUri: 'https://github.com/your-repo/shai-hulud-v2-scanner',
          rules: [
            { id: 'FORENSIC_MATCH', name: 'Forensic Match', shortDescription: { text: 'Known malicious file detected' }, defaultConfiguration: { level: 'error' } },
            { id: 'WILDCARD_MATCH', name: 'Wildcard Match', shortDescription: { text: 'Suspicious file pattern matched' }, defaultConfiguration: { level: 'error' } },
            { id: 'LOCKFILE_HIT', name: 'Lockfile Hit', shortDescription: { text: 'Compromised package in lockfile' }, defaultConfiguration: { level: 'error' } },
            { id: 'BEHAVIORAL_HIGH', name: 'High Risk Behavior', shortDescription: { text: 'High confidence malicious behavior' }, defaultConfiguration: { level: 'error' } },
            { id: 'BEHAVIORAL_MEDIUM', name: 'Suspicious Behavior', shortDescription: { text: 'Medium confidence suspicious behavior' }, defaultConfiguration: { level: 'warning' } },
            { id: 'MALICIOUS_WORKFLOW', name: 'Malicious Workflow', shortDescription: { text: 'Malicious GitHub workflow' }, defaultConfiguration: { level: 'error' } },
            { id: 'HASH_MATCH', name: 'Hash Match', shortDescription: { text: 'Known malicious file hash' }, defaultConfiguration: { level: 'error' } },
            { id: 'CACHE_INFECTION', name: 'Cache Infection', shortDescription: { text: 'Malware in system cache' }, defaultConfiguration: { level: 'error' } },
            { id: 'SUSPICIOUS_RUNNER', name: 'Suspicious Runner', shortDescription: { text: 'Suspicious self-hosted runner' }, defaultConfiguration: { level: 'error' } },
          ],
        },
      },
      results: results.findings.map(f => ({
        ruleId: f.type,
        level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning',
        message: { text: f.message },
        locations: f.file ? [{
          physicalLocation: {
            artifactLocation: { uri: f.file },
          },
        }] : [],
        properties: {
          indicators: f.indicators,
          package: f.package,
          version: f.version,
        },
      })),
    }],
  };
  
  return sarif;
}

/**
 * Print results
 */
function printResults(results, options = {}) {
  const { json, sarif, quiet, noColor } = options;
  
  if (json) {
    console.log(JSON.stringify(results, null, 2));
    return;
  }
  
  if (sarif) {
    console.log(JSON.stringify(generateSARIFReport(results), null, 2));
    return;
  }
  
  const c = noColor ? Object.fromEntries(Object.keys(colors).map(k => [k, ''])) : colors;
  
  console.log(`\n${c.bright}${c.cyan}═══════════════════════════════════════════════════════════════════════${c.reset}`);
  console.log(`${c.bright}SCAN RESULTS${c.reset}`);
  console.log(`${c.cyan}═══════════════════════════════════════════════════════════════════════${c.reset}\n`);
  
  // IOC sources
  if (results.iocSources) {
    console.log(`${c.bright}IOC Sources:${c.reset}`);
    for (const source of results.iocSources) {
      const status = source.fromCache ? `${c.yellow}(cached)${c.reset}` : `${c.green}(live)${c.reset}`;
      console.log(`  ${c.dim}•${c.reset} ${source.name}: ${source.count} packages ${status}`);
    }
    console.log();
  }
  
  // Directories scanned
  console.log(`${c.bright}Directories Scanned:${c.reset} ${results.directoriesScanned.length}`);
  if (!quiet) {
    for (const dir of results.directoriesScanned.slice(0, 10)) {
      console.log(`  ${c.dim}•${c.reset} ${redactSensitive(dir)}`);
    }
    if (results.directoriesScanned.length > 10) {
      console.log(`  ${c.dim}... and ${results.directoriesScanned.length - 10} more${c.reset}`);
    }
  }
  console.log();
  
  // Findings
  if (results.findings.length === 0) {
    console.log(`${c.green}${c.bright}✓ No Shai-Hulud 2.0 indicators detected!${c.reset}\n`);
  } else {
    console.log(`${c.red}${c.bright}⚠ FINDINGS (${results.findings.length} total):${c.reset}\n`);
    
    // Group by type
    const grouped = {};
    for (const f of results.findings) {
      if (!grouped[f.type]) grouped[f.type] = [];
      grouped[f.type].push(f);
    }
    
    for (const [type, findings] of Object.entries(grouped)) {
      console.log(`${c.bright}${type}:${c.reset} (${findings.length})`);
      for (const f of findings.slice(0, 20)) {
        console.log(`  ${formatSeverity(f.severity, noColor)} ${f.message}`);
        if (f.file) console.log(`    ${c.dim}File: ${redactSensitive(f.file)}${c.reset}`);
        if (f.package) console.log(`    ${c.dim}Package: ${f.package}@${f.version}${c.reset}`);
        if (f.indicators && f.indicators.length > 0) {
          console.log(`    ${c.dim}Indicators: ${f.indicators.join(', ')}${c.reset}`);
        }
      }
      if (findings.length > 20) {
        console.log(`  ${c.dim}... and ${findings.length - 20} more${c.reset}`);
      }
      console.log();
    }
  }
  
  // Summary
  console.log(`${c.cyan}═══════════════════════════════════════════════════════════════════════${c.reset}`);
  console.log(`${c.bright}SUMMARY${c.reset}`);
  console.log(`${c.cyan}═══════════════════════════════════════════════════════════════════════${c.reset}`);
  console.log(`  ${formatSeverity('CRITICAL', noColor)}: ${results.summary.critical}`);
  console.log(`  ${formatSeverity('HIGH', noColor)}    : ${results.summary.high}`);
  console.log(`  ${formatSeverity('MEDIUM', noColor)}  : ${results.summary.medium}`);
  console.log(`  ${formatSeverity('LOW', noColor)}     : ${results.summary.low}`);
  console.log(`  ${c.bright}TOTAL${c.reset}   : ${results.findings.length}`);
  console.log(`  ${c.dim}Scan time: ${((Date.now() - results.scanStartTime) / 1000).toFixed(2)}s${c.reset}`);
  console.log();
  
  // Emergency response if critical findings
  if (results.summary.critical > 0) {
    console.log(`${c.bgRed}${c.white} 🚨 EMERGENCY RESPONSE REQUIRED 🚨 ${c.reset}\n`);
    console.log(`${c.red}${c.bright}Your system may be compromised. Take immediate action:${c.reset}`);
    console.log(`
  1. ${c.yellow}STOP${c.reset} - Do NOT run npm install or any npm scripts
  2. ${c.yellow}KILL${c.reset} - Stop all Node.js processes: ${c.dim}killall node npm yarn pnpm${c.reset}
  3. ${c.yellow}CLEAN${c.reset} - Clear caches: ${c.dim}npm cache clean --force${c.reset}
  4. ${c.yellow}ROTATE${c.reset} - Rotate ALL credentials (GitHub, npm, AWS, etc.)
  5. ${c.yellow}AUDIT${c.reset} - Check for backdoors in .github/workflows/
  6. ${c.yellow}SEARCH${c.reset} - Look for "SHA1HULUD" runners in your GitHub repos
  
${c.bright}For detailed emergency steps, see:${c.reset}
  https://github.com/CyberDracula/shai-hulud-2-scanner#emergency-response-steps
`);
  }
}

/**
 * Print usage
 */
function printUsage() {
  console.log(banner);
  console.log(`
${colors.bright}USAGE:${colors.reset}
  node scanner.js [directory] [options]

${colors.bright}ARGUMENTS:${colors.reset}
  [directory]       Path to scan (default: current directory)

${colors.bright}OPTIONS:${colors.reset}
  -h, --help        Show this help message
  -v, --verbose     Enable verbose output
  -q, --quiet       Suppress detailed output
  -j, --json        Output as JSON
  --sarif           Output in SARIF format
  --no-color        Disable colored output
  --no-cache        Bypass IOC cache, fetch fresh data
  --full-scan       Scan system caches + project directory
  --deep            Deep analysis of all files (slower)
  --depth=N         Maximum directory depth (default: 20)
  --fail-on=LEVEL   Exit with error on: critical, high, medium (for CI/CD)
  --csv=FILE        Save CSV report to file
  --ignore=DIRS     Additional directories to ignore (comma-separated)
                    Default ignored: .git, .next, .nuxt, dist, build, out, etc.

${colors.bright}EXAMPLES:${colors.reset}
  node scanner.js                           # Scan current directory
  node scanner.js /path/to/project          # Scan specific project
  node scanner.js . --full-scan             # Scan project + system caches
  node scanner.js . --deep --verbose        # Deep analysis with verbose output
  node scanner.js . --sarif > report.sarif  # SARIF output for GitHub
  node scanner.js . --fail-on=critical      # CI/CD: fail only on critical
  node scanner.js . --ignore=.next,.output  # Skip additional directories

${colors.bright}DETECTION TYPES:${colors.reset}
  ${colors.bgRed}${colors.white} CRITICAL ${colors.reset} FORENSIC_MATCH, LOCKFILE_HIT, HASH_MATCH, MALICIOUS_WORKFLOW
  ${colors.red}HIGH${colors.reset}     BEHAVIORAL_HIGH, SUSPICIOUS_RUNNER, CACHE_INFECTION
  ${colors.yellow}MEDIUM${colors.reset}   BEHAVIORAL_MEDIUM
  ${colors.blue}LOW${colors.reset}      BEHAVIORAL_LOW

${colors.bright}MORE INFO:${colors.reset}
  https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack-on-npm-ecosystem
`);
}

/**
 * Main function
 */
async function main() {
  const args = process.argv.slice(2);
  
  // Parse options
  const options = {
    verbose: args.includes('-v') || args.includes('--verbose'),
    quiet: args.includes('-q') || args.includes('--quiet'),
    json: args.includes('-j') || args.includes('--json'),
    sarif: args.includes('--sarif'),
    noColor: args.includes('--no-color'),
    noCache: args.includes('--no-cache'),
    fullScan: args.includes('--full-scan'),
    deep: true, // always deep scan
    help: args.includes('-h') || args.includes('--help'),
  };
  
  // Parse depth option
  options.maxDepth = Infinity;
  
  // Parse fail-on option
  const failOnArg = args.find(a => a.startsWith('--fail-on='));
  options.failOn = failOnArg ? failOnArg.split('=')[1] : null;
  
  // Parse CSV output option
  const csvArg = args.find(a => a.startsWith('--csv='));
  options.csvOutput = csvArg ? csvArg.split('=')[1] : null;
  
  // Parse ignore directories option (can be specified multiple times)
  // Format: --ignore=.next --ignore=.output or --ignore=.next,.output
  const ignoreArgs = args.filter(a => a.startsWith('--ignore='));
  options.ignoreDirs = ignoreArgs.flatMap(a => a.split('=')[1].split(','));
  
  // Disable colors if requested
  if (options.noColor) {
    for (const key of Object.keys(colors)) {
      colors[key] = '';
    }
  }
  
  // Show help
  if (options.help) {
    printUsage();
    process.exit(0);
  }
  
  // Get target directory
  const dirArg = args.find(arg => !arg.startsWith('-'));
  const targetDir = path.resolve(dirArg || '.');
  
  // Validate directory
  if (!fs.existsSync(targetDir)) {
    console.error(`${colors.red}Error: Directory not found: ${targetDir}${colors.reset}`);
    process.exit(1);
  }
  
  if (!fs.statSync(targetDir).isDirectory()) {
    console.error(`${colors.red}Error: Not a directory: ${targetDir}${colors.reset}`);
    process.exit(1);
  }
  
  // Setup graceful shutdown
  setupGracefulShutdown();
  scanOptions = options;
  
  // Print banner
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(banner);
    console.log(`${colors.dim}Target: ${targetDir}${colors.reset}`);
    console.log(`${colors.dim}Options: ${Object.entries(options).filter(([,v]) => v).map(([k]) => k).join(', ') || 'defaults'}${colors.reset}`);
  }
  
  // Initialize resources
  initScanResources();
  const scanStartTime = Date.now();
  
  // Fetch dynamic IOCs
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(`\n${colors.bright}Fetching IOC data...${colors.reset}`);
  }
  
  const iocData = await fetchAllIOCs({
    noCache: options.noCache,
    verbose: options.verbose,
  });
  
  // Initialize dynamic indicators from IOC data
  initDynamicIndicators(iocData.indicators);
  
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(`${colors.green}✓ Loaded ${iocData.packages.size} total IOCs${colors.reset}`);
    if (iocData.version) {
      console.log(`${colors.dim}  Database version: ${iocData.version}${colors.reset}`);
    }
    if (iocData.lastUpdated) {
      console.log(`${colors.dim}  Last updated: ${iocData.lastUpdated}${colors.reset}`);
    }
    if (iocData.indicators && Object.keys(iocData.indicators).length > 0) {
      const indicatorCount = Object.keys(iocData.indicators).length;
      console.log(`${colors.dim}  Indicator categories: ${indicatorCount}${colors.reset}`);
    }
  }
  
  // Find all directories to scan
  const workspacePackages = findWorkspacePackages(targetDir);
  const allPackageDirs = findAllPackageJsonDirs(targetDir);
  const directoriesToScan = [...new Set([...workspacePackages, ...allPackageDirs])];
  
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(`\n${colors.bright}Found ${directoriesToScan.length} package(s) to scan${colors.reset}`);
  }
  
  // Scan all directories in parallel
  const allFindings = [];
  
  // Process directories in parallel batches for maximum speed
  const dirPromises = directoriesToScan.map(dir => scanDirectory(dir, options, iocData, dir));
  const dirResults = await Promise.all(dirPromises);
  for (let i = 0; i < dirResults.length; i++) {
    for (let j = 0; j < dirResults[i].length; j++) {
      allFindings.push(dirResults[i][j]);
    }
  }
  
  // Scan system caches if requested
  if (options.fullScan && !isShuttingDown) {
    const cacheFindings = await scanSystemCaches(options, iocData);
    for (let i = 0; i < cacheFindings.length; i++) {
      allFindings.push(cacheFindings[i]);
    }
  }
  
  // Calculate summary (single pass for efficiency)
  const summary = { critical: 0, high: 0, medium: 0, low: 0 };
  for (let i = 0; i < allFindings.length; i++) {
    const severity = allFindings[i].severity;
    if (severity === SEVERITY.CRITICAL) summary.critical++;
    else if (severity === SEVERITY.HIGH) summary.high++;
    else if (severity === SEVERITY.MEDIUM) summary.medium++;
    else if (severity === SEVERITY.LOW) summary.low++;
  }
  
  // Build results
  const results = {
    timestamp: new Date().toISOString(),
    scanStartTime,
    targetDirectory: targetDir,
    directoriesScanned: directoriesToScan,
    iocSources: iocData.results.sources,
    iocVersion: iocData.version,
    iocLastUpdated: iocData.lastUpdated,
    totalIOCs: iocData.packages.size,
    findings: allFindings,
    summary,
    scanDuration: Date.now() - scanStartTime,
  };
  
  // Print results
  printResults(results, options);
  
  // Save CSV report if requested
  if (options.csvOutput) {
    generateCSVReport(results, options.csvOutput);
    if (!options.json && !options.sarif) {
      console.log(`${colors.green}✓ CSV report saved to ${options.csvOutput}${colors.reset}`);
    }
  }
  
  // Determine exit code
  let exitCode = 0;
  if (options.failOn) {
    switch (options.failOn) {
      case 'critical':
        exitCode = summary.critical > 0 ? 2 : 0;
        break;
      case 'high':
        exitCode = (summary.critical > 0 || summary.high > 0) ? 2 : 0;
        break;
      case 'medium':
        exitCode = (summary.critical > 0 || summary.high > 0 || summary.medium > 0) ? 2 : 0;
        break;
    }
  } else {
    // Default behavior
    if (summary.critical > 0) exitCode = 2;
    else if (summary.high > 0) exitCode = 1;
  }
  
  process.exit(exitCode);
}

// Run
main().catch(err => {
  console.error(`${colors.red}Fatal error: ${err.message}${colors.reset}`);
  process.exit(1);
});
