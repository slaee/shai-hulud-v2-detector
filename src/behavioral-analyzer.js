/**
 * Advanced Behavioral Analysis for Install Scripts and Code
 * Detects malicious patterns in preinstall/postinstall scripts and source files
 */

const {
  BEHAVIORAL_INDICATORS,
  SAFE_SCRIPT_WHITELIST,
  DANGEROUS_LIFECYCLE_HOOKS,
  SEVERITY,
  FINDING_TYPES,
  LEGITIMATE_SECURITY_REFERENCES,
} = require('./ioc-data');

// Allowlist security research references to avoid false positives
function isLegitimateSecurityReference(text = '') {
  return LEGITIMATE_SECURITY_REFERENCES.some(pattern => pattern.test(text));
}

/**
 * Check if script matches whitelist (safe scripts)
 * @param {string} script - Script content
 * @returns {boolean}
 */
function isWhitelisted(script) {
  if (!script || typeof script !== 'string') return false;
  const trimmed = script.trim();
  return SAFE_SCRIPT_WHITELIST.some(pattern => pattern.test(trimmed));
}

/**
 * Analyze a single script for malicious patterns
 * @param {string} script - Script content
 * @param {string} scriptName - Name of the script (e.g., 'preinstall')
 * @returns {Array} Array of findings
 */
function analyzeScript(script, scriptName) {
  const findings = [];
  
  if (!script || typeof script !== 'string') return findings;
  
  const trimmed = script.trim();
  const isLegitimate = isLegitimateSecurityReference(trimmed);
  
  // Skip empty scripts
  if (!trimmed) return findings;
  
  // Check whitelist first
  if (isWhitelisted(trimmed)) return findings;
  
  const isLifecycleHook = DANGEROUS_LIFECYCLE_HOOKS.includes(scriptName);
  
  // Check HIGH confidence patterns
  for (const [category, patterns] of Object.entries(BEHAVIORAL_INDICATORS.HIGH_CONFIDENCE)) {
    for (const pattern of patterns) {
      if (pattern.test(trimmed)) {
        if (category === 'SHAI_HULUD' && isLegitimate) continue;
        findings.push({
          type: FINDING_TYPES.BEHAVIORAL_HIGH,
          severity: SEVERITY.CRITICAL,
          category,
          scriptName,
          scriptContent: truncateScript(trimmed),
          pattern: pattern.toString(),
          isLifecycleHook,
          indicators: [`HIGH_${category}`],
          message: `High confidence malicious pattern detected in "${scriptName}": ${category}`,
        });
        // Don't break - collect all matches
      }
    }
  }
  
  // Check MEDIUM confidence patterns (only if it's a lifecycle hook)
  if (isLifecycleHook) {
    for (const [category, patterns] of Object.entries(BEHAVIORAL_INDICATORS.MEDIUM_CONFIDENCE)) {
      for (const pattern of patterns) {
        if (pattern.test(trimmed)) {
          if (category === 'SHAI_HULUD' && isLegitimate) continue;
          findings.push({
            type: FINDING_TYPES.BEHAVIORAL_MEDIUM,
            severity: SEVERITY.HIGH,
            category,
            scriptName,
            scriptContent: truncateScript(trimmed),
            pattern: pattern.toString(),
            isLifecycleHook,
            indicators: [`MEDIUM_${category}`],
            message: `Suspicious pattern detected in lifecycle hook "${scriptName}": ${category}`,
          });
        }
      }
    }
  }
  
  return deduplicateFindings(findings);
}

/**
 * Analyze all scripts in a package.json
 * @param {Object} scripts - Scripts object from package.json
 * @param {string} filePath - Path to package.json
 * @returns {Array} Array of findings
 */
function analyzePackageScripts(scripts, filePath) {
  const findings = [];
  
  if (!scripts || typeof scripts !== 'object') return findings;
  
  for (const [scriptName, scriptContent] of Object.entries(scripts)) {
    const scriptFindings = analyzeScript(scriptContent, scriptName);
    for (const finding of scriptFindings) {
      finding.file = filePath;
      findings.push(finding);
    }
  }
  
  return findings;
}

/**
 * Analyze JavaScript/TypeScript source file content
 * @param {string} content - File content
 * @param {string} filePath - File path
 * @returns {Array} Array of findings
 */
function analyzeSourceFile(content, filePath) {
  const findings = [];
  
  if (!content || typeof content !== 'string') return findings;
  
  // Check HIGH confidence patterns
  for (const [category, patterns] of Object.entries(BEHAVIORAL_INDICATORS.HIGH_CONFIDENCE)) {
    for (const pattern of patterns) {
      const matches = content.match(pattern);
      if (matches) {
        if (category === 'SHAI_HULUD' && isLegitimateSecurityReference(content)) continue;
        findings.push({
          type: FINDING_TYPES.BEHAVIORAL_HIGH,
          severity: SEVERITY.CRITICAL,
          category,
          file: filePath,
          matchCount: matches.length,
          indicators: [`HIGH_${category}`],
          message: `High confidence malicious pattern in file: ${category}`,
          context: extractContext(content, pattern),
        });
      }
    }
  }
  
  // Check MEDIUM confidence patterns
  for (const [category, patterns] of Object.entries(BEHAVIORAL_INDICATORS.MEDIUM_CONFIDENCE)) {
    for (const pattern of patterns) {
      const matches = content.match(pattern);
      if (matches) {
        if (category === 'SHAI_HULUD' && isLegitimateSecurityReference(content)) continue;
        findings.push({
          type: FINDING_TYPES.BEHAVIORAL_MEDIUM,
          severity: SEVERITY.HIGH,
          category,
          file: filePath,
          matchCount: matches.length,
          indicators: [`MEDIUM_${category}`],
          message: `Suspicious pattern in file: ${category}`,
          context: extractContext(content, pattern),
        });
      }
    }
  }
  
  return deduplicateFindings(findings);
}

/**
 * Check if content appears to be heavily obfuscated
 * @param {string} content - File content
 * @returns {Object|null} Obfuscation analysis result
 */
function detectObfuscation(content) {
  if (!content || typeof content !== 'string') return null;
  
  const indicators = [];
  let score = 0;
  
  // Check entropy (high entropy = likely obfuscated)
  const entropy = calculateEntropy(content);
  if (entropy > 5.5) {
    indicators.push(`High entropy: ${entropy.toFixed(2)}`);
    score += 2;
  }
  
  // Check for long strings without spaces (likely encoded)
  const longStrings = content.match(/[^\s]{200,}/g);
  if (longStrings && longStrings.length > 0) {
    indicators.push(`Long unbroken strings: ${longStrings.length}`);
    score += longStrings.length;
  }
  
  // Check for excessive hex/unicode escapes
  const hexEscapes = (content.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
  const unicodeEscapes = (content.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
  if (hexEscapes > 50) {
    indicators.push(`Hex escapes: ${hexEscapes}`);
    score += 2;
  }
  if (unicodeEscapes > 50) {
    indicators.push(`Unicode escapes: ${unicodeEscapes}`);
    score += 2;
  }
  
  // Check for eval/Function with encoded strings
  if (/eval\s*\([^)]*(?:atob|Buffer\.from|fromCharCode)/i.test(content)) {
    indicators.push('Eval with encoding');
    score += 5;
  }
  if (/new\s+Function\s*\([^)]*(?:atob|Buffer\.from|fromCharCode)/i.test(content)) {
    indicators.push('Function constructor with encoding');
    score += 5;
  }
  
  // Check for array-based obfuscation patterns
  const arrayPatterns = content.match(/\[['"][^'"]+['"](?:,['"][^'"]+['"]){10,}\]/g);
  if (arrayPatterns) {
    indicators.push(`String arrays: ${arrayPatterns.length}`);
    score += arrayPatterns.length * 2;
  }
  
  if (score >= 5) {
    return {
      isObfuscated: true,
      score,
      indicators,
      severity: score >= 10 ? SEVERITY.CRITICAL : SEVERITY.HIGH,
    };
  }
  
  return null;
}

/**
 * Calculate Shannon entropy of content
 * @param {string} content - Content to analyze
 * @returns {number} Entropy value
 */
function calculateEntropy(content) {
  const freq = {};
  for (const char of content) {
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  const len = content.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  
  return entropy;
}

/**
 * Extract context around a pattern match
 * @param {string} content - Full content
 * @param {RegExp} pattern - Pattern to find
 * @param {number} contextSize - Characters of context
 * @returns {string} Context string
 */
function extractContext(content, pattern, contextSize = 100) {
  const match = content.match(pattern);
  if (!match) return '';
  
  const index = content.indexOf(match[0]);
  const start = Math.max(0, index - contextSize);
  const end = Math.min(content.length, index + match[0].length + contextSize);
  
  let context = content.slice(start, end);
  if (start > 0) context = '...' + context;
  if (end < content.length) context = context + '...';
  
  return context.replace(/\n/g, '\\n').substring(0, 300);
}

/**
 * Truncate script for display
 * @param {string} script - Script content
 * @param {number} maxLen - Maximum length
 * @returns {string} Truncated script
 */
function truncateScript(script, maxLen = 200) {
  if (script.length <= maxLen) return script;
  return script.substring(0, maxLen) + '...';
}

/**
 * Deduplicate findings by type and category
 * @param {Array} findings - Array of findings
 * @returns {Array} Deduplicated findings
 */
function deduplicateFindings(findings) {
  const seen = new Set();
  return findings.filter(f => {
    const key = `${f.type}:${f.category}:${f.file || f.scriptName}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Aggregate all indicators from findings
 * @param {Array} findings - Array of findings
 * @returns {Array} Unique indicators
 */
function aggregateIndicators(findings) {
  const indicators = new Set();
  for (const finding of findings) {
    if (finding.indicators) {
      for (const ind of finding.indicators) {
        indicators.add(ind);
      }
    }
  }
  return Array.from(indicators);
}

module.exports = {
  analyzeScript,
  analyzePackageScripts,
  analyzeSourceFile,
  detectObfuscation,
  calculateEntropy,
  isWhitelisted,
  aggregateIndicators,
};

