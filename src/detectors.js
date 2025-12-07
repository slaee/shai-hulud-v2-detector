/**
 * Detection modules for various Shai-Hulud 2.0 attack indicators
 * NOTE: This module is deprecated - use behavioral-analyzer.js and scanner.js instead
 */

const fs = require('fs');
const path = require('path');
const {
  FORENSIC_FILES,
  WILDCARD_FILE_PATTERNS,
  BEHAVIORAL_INDICATORS,
  COMPROMISED_PACKAGE_PATTERNS,
} = require('./ioc-data');

// Derive patterns from ioc-data
const MALICIOUS_SCRIPTS = Array.from(FORENSIC_FILES);
const SUSPICIOUS_SCRIPT_PATTERNS = BEHAVIORAL_INDICATORS.HIGH_CONFIDENCE.REMOTE_CODE_EXEC;
const TRUFFLEHOG_PATTERNS = ['trufflehog', 'trufflesecurity', 'credential-scan', 'secret-scan'];
const SHA1HULUD_PATTERNS = ['sha1hulud', 'shai-hulud', 'shai_hulud', 'SHA1HULUD'];
const ENV_EXFILTRATION_PATTERNS = BEHAVIORAL_INDICATORS.MEDIUM_CONFIDENCE.CREDENTIAL_ACCESS;
const SUSPICIOUS_NETWORK_PATTERNS = BEHAVIORAL_INDICATORS.MEDIUM_CONFIDENCE.INSECURE_NETWORK;

/**
 * Check if a package is in the compromised packages list
 * NOTE: This function only checks pattern matching - use scanner.js isCompromisedPackage for full IOC check
 * @param {string} packageName - Package name to check
 * @returns {boolean}
 */
function isCompromisedPackage(packageName) {
  // Normalize package name (handle scoped packages)
  const normalizedName = packageName.toLowerCase().trim();
  return COMPROMISED_PACKAGE_PATTERNS.some(pattern => pattern.test(normalizedName));
}

/**
 * Check dependencies against compromised packages list
 * @param {Object} dependencies - Dependencies object from lockfile
 * @returns {Array} Array of compromised package findings
 */
function detectCompromisedPackages(dependencies) {
  const findings = [];
  
  for (const [name, info] of Object.entries(dependencies)) {
    if (isCompromisedPackage(name)) {
      findings.push({
        type: 'COMPROMISED_PACKAGE',
        severity: 'CRITICAL',
        package: name,
        version: info.version || 'unknown',
        message: `Package "${name}" is in the Shai-Hulud 2.0 compromised packages list`
      });
    }
  }
  
  return findings;
}

/**
 * Check for malicious script files in node_modules
 * @param {string} dir - Directory to scan
 * @returns {Array} Array of malicious script findings
 */
function detectMaliciousScripts(dir) {
  const findings = [];
  const nodeModulesPath = path.join(dir, 'node_modules');
  
  if (!fs.existsSync(nodeModulesPath)) {
    return findings;
  }
  
  const searchFiles = (searchDir, depth = 0) => {
    if (depth > 5) return; // Limit recursion depth
    
    try {
      const entries = fs.readdirSync(searchDir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(searchDir, entry.name);
        
        if (entry.isDirectory()) {
          // Don't recurse into .git or deeply nested node_modules
          if (entry.name !== '.git' && entry.name !== '.cache') {
            searchFiles(fullPath, depth + 1);
          }
        } else if (entry.isFile()) {
          // Check if filename matches malicious patterns
          if (MALICIOUS_SCRIPTS.includes(entry.name)) {
            findings.push({
              type: 'MALICIOUS_SCRIPT',
              severity: 'CRITICAL',
              file: fullPath,
              filename: entry.name,
              message: `Malicious script file detected: "${entry.name}"`
            });
          }
        }
      }
    } catch (error) {
      // Ignore permission errors
    }
  };
  
  searchFiles(nodeModulesPath);
  return findings;
}

/**
 * Check package.json scripts for suspicious patterns
 * @param {Object} scripts - Scripts object from package.json
 * @param {string} filePath - Path to package.json
 * @returns {Array} Array of suspicious script findings
 */
function detectSuspiciousScripts(scripts, filePath) {
  const findings = [];
  const suspiciousHooks = ['preinstall', 'postinstall', 'preuninstall', 'postuninstall', 'prepublish', 'prepare'];
  
  for (const [scriptName, scriptContent] of Object.entries(scripts)) {
    // Check if it's a lifecycle hook
    const isHook = suspiciousHooks.includes(scriptName);
    
    // Check for malicious script patterns
    for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
      if (pattern.test(scriptContent)) {
        findings.push({
          type: 'SUSPICIOUS_SCRIPT',
          severity: isHook ? 'HIGH' : 'MEDIUM',
          file: filePath,
          scriptName,
          scriptContent: scriptContent.substring(0, 200) + (scriptContent.length > 200 ? '...' : ''),
          message: `Suspicious pattern in "${scriptName}" script`
        });
        break;
      }
    }
    
    // Check for malicious script filenames in the command
    for (const maliciousScript of MALICIOUS_SCRIPTS) {
      if (scriptContent.includes(maliciousScript)) {
        findings.push({
          type: 'MALICIOUS_SCRIPT_REFERENCE',
          severity: 'CRITICAL',
          file: filePath,
          scriptName,
          maliciousScript,
          message: `Script "${scriptName}" references malicious file: "${maliciousScript}"`
        });
      }
    }
  }
  
  return findings;
}

/**
 * Scan file content for TruffleHog indicators
 * @param {string} content - File content
 * @param {string} filePath - Path to file
 * @returns {Array} Array of TruffleHog findings
 */
function detectTruffleHogPatterns(content, filePath) {
  const findings = [];
  
  for (const pattern of TRUFFLEHOG_PATTERNS) {
    if (content.includes(pattern)) {
      findings.push({
        type: 'TRUFFLEHOG_INDICATOR',
        severity: 'HIGH',
        file: filePath,
        pattern,
        message: `TruffleHog credential scanning indicator found: "${pattern}"`
      });
    }
  }
  
  return findings;
}

/**
 * Scan file content for SHA1HULUD runner indicators
 * @param {string} content - File content
 * @param {string} filePath - Path to file
 * @returns {Array} Array of SHA1HULUD findings
 */
function detectSha1HuludPatterns(content, filePath) {
  const findings = [];
  
  for (const pattern of SHA1HULUD_PATTERNS) {
    if (content.toLowerCase().includes(pattern.toLowerCase())) {
      findings.push({
        type: 'SHA1HULUD_INDICATOR',
        severity: 'CRITICAL',
        file: filePath,
        pattern,
        message: `SHA1HULUD runner indicator found: "${pattern}"`
      });
    }
  }
  
  return findings;
}

/**
 * Scan file content for credential/secrets exfiltration patterns
 * @param {string} content - File content
 * @param {string} filePath - Path to file
 * @returns {Array} Array of exfiltration findings
 */
function detectExfiltrationPatterns(content, filePath) {
  const findings = [];
  
  // Check for environment variable access patterns
  for (const pattern of ENV_EXFILTRATION_PATTERNS) {
    if (pattern.test(content)) {
      const match = content.match(pattern);
      findings.push({
        type: 'CREDENTIAL_ACCESS',
        severity: 'HIGH',
        file: filePath,
        pattern: match ? match[0] : pattern.toString(),
        message: `Suspicious credential/secrets access pattern detected`
      });
    }
  }
  
  // Check for suspicious network patterns
  for (const pattern of SUSPICIOUS_NETWORK_PATTERNS) {
    if (pattern.test(content)) {
      const match = content.match(pattern);
      findings.push({
        type: 'SUSPICIOUS_NETWORK',
        severity: 'MEDIUM',
        file: filePath,
        pattern: match ? match[0] : pattern.toString(),
        message: `Suspicious network/exfiltration pattern detected`
      });
    }
  }
  
  return findings;
}

/**
 * Scan a JavaScript/TypeScript file for malicious patterns
 * @param {string} filePath - Path to file
 * @returns {Array} Array of findings
 */
function scanJsFile(filePath) {
  const findings = [];
  
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    
    // Run all content-based detectors
    findings.push(...detectTruffleHogPatterns(content, filePath));
    findings.push(...detectSha1HuludPatterns(content, filePath));
    findings.push(...detectExfiltrationPatterns(content, filePath));
    
    // Check for obfuscated code patterns
    const obfuscationPatterns = [
      /eval\s*\(\s*atob\s*\(/,
      /eval\s*\(\s*Buffer\.from\s*\(/,
      /new\s+Function\s*\(\s*atob/,
      /\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}.*\\x[0-9a-fA-F]{2}/,
      /String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+/
    ];
    
    for (const pattern of obfuscationPatterns) {
      if (pattern.test(content)) {
        findings.push({
          type: 'OBFUSCATED_CODE',
          severity: 'HIGH',
          file: filePath,
          message: 'Potentially obfuscated malicious code detected'
        });
        break;
      }
    }
    
  } catch (error) {
    // Ignore read errors
  }
  
  return findings;
}

/**
 * Check for malicious GitHub Actions workflows
 * @param {string} dir - Directory to scan
 * @returns {Array} Array of findings
 */
function detectMaliciousWorkflows(dir) {
  const findings = [];
  const workflowsDir = path.join(dir, '.github', 'workflows');
  
  if (!fs.existsSync(workflowsDir)) {
    return findings;
  }
  
  try {
    const files = fs.readdirSync(workflowsDir);
    
    for (const file of files) {
      if (file.endsWith('.yml') || file.endsWith('.yaml')) {
        const filePath = path.join(workflowsDir, file);
        const content = fs.readFileSync(filePath, 'utf-8');
        
        // Check for self-hosted runner abuse
        if (content.includes('self-hosted') && (
          content.toLowerCase().includes('shai') ||
          content.toLowerCase().includes('hulud') ||
          content.toLowerCase().includes('trufflehog')
        )) {
          findings.push({
            type: 'MALICIOUS_WORKFLOW',
            severity: 'CRITICAL',
            file: filePath,
            message: 'Potentially malicious GitHub Actions workflow detected (self-hosted runner with suspicious patterns)'
          });
        }
        
        // Check for secrets exfiltration in workflows
        const secretsPattern = /\$\{\{\s*secrets\.[^}]+\}\}/g;
        const curlPattern = /curl.*\$\{\{/;
        
        if (secretsPattern.test(content) && curlPattern.test(content)) {
          findings.push({
            type: 'WORKFLOW_SECRETS_EXFIL',
            severity: 'HIGH',
            file: filePath,
            message: 'Workflow may be exfiltrating secrets via curl'
          });
        }
        
        // Run general pattern detection
        findings.push(...detectSha1HuludPatterns(content, filePath));
        findings.push(...detectTruffleHogPatterns(content, filePath));
      }
    }
  } catch (error) {
    // Ignore errors
  }
  
  return findings;
}

module.exports = {
  isCompromisedPackage,
  detectCompromisedPackages,
  detectMaliciousScripts,
  detectSuspiciousScripts,
  detectTruffleHogPatterns,
  detectSha1HuludPatterns,
  detectExfiltrationPatterns,
  scanJsFile,
  detectMaliciousWorkflows
};

