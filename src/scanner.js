#!/usr/bin/env node

/**
 * Shai-Hulud 2.0 High-Precision Scanner
 * 
 * Advanced forensic auditing tool for detecting Shai-Hulud 2.0 npm supply chain attacks.
 * Features:
 * - Dynamic IOC fetching from Wiz Research and community feeds
 * - Behavioral heuristics for install script analysis
 * - File hash verification against known malicious hashes
 * - Symlink and path traversal protection
 * - Resource limits (memory, time, file count)
 * - System cache scanning (npm, yarn, pnpm, nvm)
 * - Monorepo and workspace support
 * - SARIF output for CI/CD integration
 * - Graceful shutdown with partial reports
 * 
 * Sources: 
 * - https://www.netskope.com/blog/shai-hulud-2-0-aggressive-automated-one-of-fastest-spreading-npm-supply-chain-attacks-ever-observed
 * - https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack-on-npm-ecosystem
 * - https://github.com/CyberDracula/shai-hulud-2-scanner
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');

// Import modules
const { findLockfiles, parseLockfile, parsePackageJson } = require('./lockfile-parsers');
const { findWorkspacePackages, findAllPackageJsonDirs } = require('./workspace-scanner');
const { fetchAllIOCs } = require('./ioc-fetcher');
const { analyzePackageScripts, analyzeSourceFile, detectObfuscation } = require('./behavioral-analyzer');
const {
  initScanResources,
  checkResourceLimits,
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
  RESOURCE_LIMITS,
  SEVERITY,
  FINDING_TYPES,
} = require('./ioc-data');
const { COMPROMISED_PACKAGES } = require('./compromised-packages');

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
 */
function isCompromisedPackage(packageName, dynamicIOCs) {
  // Check static list
  if (COMPROMISED_PACKAGES.includes(packageName)) return true;
  
  // Check dynamic IOCs
  if (dynamicIOCs && dynamicIOCs.has(packageName)) return true;
  
  // Check pattern matches
  for (const pattern of COMPROMISED_PACKAGE_PATTERNS) {
    if (pattern.test(packageName)) return true;
  }
  
  return false;
}

/**
 * Check for forensic file matches
 */
function checkForensicMatch(filename) {
  // Exact match
  if (FORENSIC_FILES.has(filename)) {
    return { match: true, type: 'exact' };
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
 * Check for malicious workflow files
 */
function checkMaliciousWorkflow(filename) {
  // Exact match
  if (MALICIOUS_WORKFLOW_FILES.has(filename)) {
    return { match: true, type: 'exact' };
  }
  
  // Pattern match
  for (const pattern of MALICIOUS_WORKFLOW_PATTERNS) {
    if (pattern.test(filename)) {
      return { match: true, type: 'pattern', pattern: pattern.toString() };
    }
  }
  
  return { match: false };
}

/**
 * Scan a directory recursively
 */
function scanDirectory(dir, options = {}, dynamicIOCs = null, rootDir = null) {
  const {
    depth = 0,
    maxDepth = RESOURCE_LIMITS.maxDepth,
    deep = false,
    verbose = false,
    scanCache = false,
  } = options;
  
  rootDir = rootDir || dir;
  const findings = [];
  
  // Check resource limits
  const limitCheck = checkResourceLimits();
  if (limitCheck) {
    console.log(`${colors.yellow}⚠ Resource limit reached: ${limitCheck.type}${colors.reset}`);
    return findings;
  }
  
  // Check depth
  if (depth > maxDepth) return findings;
  
  // Check path safety
  const pathCheck = isPathSafe(dir, rootDir);
  if (!pathCheck.safe) {
    if (verbose) {
      console.log(`${colors.dim}Skipping unsafe path: ${dir} (${pathCheck.reason})${colors.reset}`);
    }
    return findings;
  }
  
  // Scan lockfiles in this directory
  const lockfiles = findLockfiles(dir);
  
  for (const lockfile of lockfiles) {
    if (verbose) {
      console.log(`${colors.dim}  Scanning: ${lockfile.path}${colors.reset}`);
    }
    
    const parsed = parseLockfile(lockfile.path, lockfile.type);
    
    // Check for compromised packages
    if (parsed.dependencies) {
      for (const [name, info] of Object.entries(parsed.dependencies)) {
        if (isCompromisedPackage(name, dynamicIOCs)) {
          findings.push({
            type: FINDING_TYPES.LOCKFILE_HIT,
            severity: SEVERITY.CRITICAL,
            package: name,
            version: info.version || 'unknown',
            file: lockfile.path,
            lockfileType: lockfile.type,
            location: scanCache ? 'cache' : 'project',
            message: `Compromised package "${name}" found in ${lockfile.type}`,
            indicators: ['LOCKFILE_HIT', 'COMPROMISED_PACKAGE'],
          });
        }
      }
    }
    
    // Check for suspicious scripts in package.json
    if (lockfile.type === 'package.json' && parsed.scripts) {
      const scriptFindings = analyzePackageScripts(parsed.scripts, lockfile.path);
      findings.push(...scriptFindings);
    }
  }
  
  // Scan for malicious files
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    
    for (const entry of entries) {
      if (isShuttingDown) break;
      
      const fullPath = path.join(dir, entry.name);
      incrementFilesScanned();
      
      // Skip certain directories
      if (entry.isDirectory()) {
        // Default skip dirs: version control, caches, build outputs
        const defaultSkipDirs = [
          '.git', '.cache', '.svn', '.hg',           // VCS
          'dist', 'build', 'out', '.output',         // Build outputs
          '.next', '.nuxt', '.svelte-kit',           // Framework build dirs
          '.turbo', '.parcel-cache', '.vite',        // Build tool caches
          'coverage', '__pycache__', '.pytest_cache' // Test/Python caches
        ];
        const skipDirs = [...defaultSkipDirs, ...(options.ignoreDirs || [])];
        if (skipDirs.includes(entry.name)) continue;
        
        // Handle node_modules
        if (entry.name === 'node_modules') {
          if (deep) {
            findings.push(...scanDirectory(fullPath, { ...options, depth: depth + 1 }, dynamicIOCs, rootDir));
          } else {
            // Quick scan of node_modules for forensic files only
            findings.push(...quickScanNodeModules(fullPath, rootDir, verbose));
          }
          continue;
        }
        
        // Handle .github/workflows
        if (entry.name === '.github') {
          findings.push(...scanGitHubDir(fullPath, rootDir, verbose));
          continue;
        }
        
        // Recurse into subdirectory
        findings.push(...scanDirectory(fullPath, { ...options, depth: depth + 1 }, dynamicIOCs, rootDir));
        continue;
      }
      
      // Check file safety
      const fileCheck = isFileSafe(fullPath, rootDir);
      if (!fileCheck.safe) {
        if (verbose) {
          console.log(`${colors.dim}Skipping unsafe file: ${fullPath} (${fileCheck.reason})${colors.reset}`);
        }
        continue;
      }
      
      // Check for forensic file matches
      const forensicMatch = checkForensicMatch(entry.name);
      if (forensicMatch.match) {
        findings.push({
          type: forensicMatch.type === 'exact' ? FINDING_TYPES.FORENSIC_MATCH : FINDING_TYPES.WILDCARD_MATCH,
          severity: SEVERITY.CRITICAL,
          file: fullPath,
          filename: entry.name,
          matchType: forensicMatch.type,
          pattern: forensicMatch.pattern,
          message: `Malicious file detected: "${entry.name}"`,
          indicators: [forensicMatch.type === 'exact' ? 'FORENSIC_MATCH' : 'WILDCARD_MATCH'],
        });
        
        // Calculate hash for forensic evidence
        const hash = calculateFileHash(fullPath);
        if (hash) {
          findings[findings.length - 1].sha256 = hash;
          
          // Check against known malicious hashes
          if (KNOWN_MALICIOUS_HASHES.has(hash)) {
            findings[findings.length - 1].type = FINDING_TYPES.HASH_MATCH;
            findings[findings.length - 1].indicators.push('HASH_MATCH');
          }
        }
      }
      
      // Deep analysis of JS files if enabled
      if (deep && /\.(js|mjs|cjs)$/.test(entry.name)) {
        try {
          const content = fs.readFileSync(fullPath, 'utf-8');
          
          // Analyze source file
          const sourceFindings = analyzeSourceFile(content, fullPath);
          findings.push(...sourceFindings);
          
          // Check for obfuscation
          const obfuscation = detectObfuscation(content);
          if (obfuscation && obfuscation.isObfuscated) {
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
    }
  } catch (error) {
    if (verbose) {
      console.log(`${colors.dim}Error scanning ${dir}: ${error.message}${colors.reset}`);
    }
  }
  
  // Store partial findings for graceful shutdown
  partialFindings.push(...findings);
  
  return findings;
}

/**
 * Quick scan of node_modules for forensic files only (faster)
 */
function quickScanNodeModules(nodeModulesPath, rootDir, verbose) {
  const findings = [];
  const maxDepth = 5;
  
  const scan = (dir, depth) => {
    if (depth > maxDepth || isShuttingDown) return;
    
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        incrementFilesScanned();
        
        if (entry.isDirectory()) {
          if (entry.name !== '.git' && entry.name !== '.cache') {
            scan(fullPath, depth + 1);
          }
        } else {
          // Check for forensic matches
          const forensicMatch = checkForensicMatch(entry.name);
          if (forensicMatch.match) {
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
    } catch (error) {
      // Ignore errors
    }
  };
  
  scan(nodeModulesPath, 0);
  return findings;
}

/**
 * Scan .github directory for malicious workflows
 */
function scanGitHubDir(githubPath, rootDir, verbose) {
  const findings = [];
  const workflowsPath = path.join(githubPath, 'workflows');
  
  if (!fs.existsSync(workflowsPath)) return findings;
  
  try {
    const entries = fs.readdirSync(workflowsPath, { withFileTypes: true });
    
    for (const entry of entries) {
      if (!entry.isFile()) continue;
      
      const fullPath = path.join(workflowsPath, entry.name);
      incrementFilesScanned();
      
      // Check for malicious workflow files
      const workflowMatch = checkMaliciousWorkflow(entry.name);
      if (workflowMatch.match) {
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
      
      // Scan workflow content for suspicious patterns
      if (/\.ya?ml$/i.test(entry.name)) {
        try {
          const content = fs.readFileSync(fullPath, 'utf-8');
          
          // Check for self-hosted runner abuse
          if (/self-hosted/i.test(content)) {
            if (/sha1hulud/i.test(content) || /shai-?hulud/i.test(content)) {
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
          
          // Check for TruffleHog references
          if (/trufflehog/i.test(content)) {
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
          if (/\$\{\{\s*secrets\./i.test(content) && /curl|wget|fetch/i.test(content)) {
            if (!/upload-artifact/i.test(content)) {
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
      }
    }
  } catch (error) {
    // Ignore errors
  }
  
  return findings;
}

/**
 * Scan system caches
 */
function scanSystemCaches(options, dynamicIOCs) {
  const { verbose } = options;
  const findings = [];
  
  const cachePaths = getSystemCachePaths();
  
  if (verbose && cachePaths.length > 0) {
    console.log(`\n${colors.bright}Scanning system caches...${colors.reset}`);
  }
  
  for (const { path: cachePath, manager } of cachePaths) {
    if (verbose) {
      console.log(`  ${colors.dim}${manager}: ${cachePath}${colors.reset}`);
    }
    
    const cacheFindings = scanDirectory(cachePath, { ...options, scanCache: true }, dynamicIOCs, cachePath);
    
    // Mark findings as cache infections
    for (const finding of cacheFindings) {
      if (!finding.indicators.includes('CACHE_INFECTION')) {
        finding.indicators.push('CACHE_INFECTION');
      }
      finding.cacheManager = manager;
      finding.cachePath = cachePath;
    }
    
    findings.push(...cacheFindings);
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
    deep: args.includes('--deep'),
    help: args.includes('-h') || args.includes('--help'),
  };
  
  // Parse depth option
  const depthArg = args.find(a => a.startsWith('--depth='));
  options.maxDepth = depthArg ? parseInt(depthArg.split('=')[1]) : RESOURCE_LIMITS.maxDepth;
  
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
  
  const { packages: dynamicIOCs, results: iocResults } = await fetchAllIOCs({
    noCache: options.noCache,
    verbose: options.verbose,
  });
  
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(`${colors.green}✓ Loaded ${dynamicIOCs.size + COMPROMISED_PACKAGES.length} total IOCs${colors.reset}`);
  }
  
  // Find all directories to scan
  const workspacePackages = findWorkspacePackages(targetDir);
  const allPackageDirs = findAllPackageJsonDirs(targetDir);
  const directoriesToScan = [...new Set([...workspacePackages, ...allPackageDirs])];
  
  if (!options.quiet && !options.json && !options.sarif) {
    console.log(`\n${colors.bright}Found ${directoriesToScan.length} package(s) to scan${colors.reset}`);
  }
  
  // Scan all directories
  const allFindings = [];
  
  for (const dir of directoriesToScan) {
    if (isShuttingDown) break;
    
    const findings = scanDirectory(dir, options, dynamicIOCs, dir);
    allFindings.push(...findings);
  }
  
  // Scan system caches if requested
  if (options.fullScan && !isShuttingDown) {
    const cacheFindings = scanSystemCaches(options, dynamicIOCs);
    allFindings.push(...cacheFindings);
  }
  
  // Calculate summary
  const summary = {
    critical: allFindings.filter(f => f.severity === SEVERITY.CRITICAL).length,
    high: allFindings.filter(f => f.severity === SEVERITY.HIGH).length,
    medium: allFindings.filter(f => f.severity === SEVERITY.MEDIUM).length,
    low: allFindings.filter(f => f.severity === SEVERITY.LOW).length,
  };
  
  // Build results
  const results = {
    timestamp: new Date().toISOString(),
    scanStartTime,
    targetDirectory: targetDir,
    directoriesScanned: directoriesToScan,
    iocSources: iocResults.sources,
    totalIOCs: dynamicIOCs.size + COMPROMISED_PACKAGES.length,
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
