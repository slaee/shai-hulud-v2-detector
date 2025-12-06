/**
 * Security utilities for safe scanning
 * Includes: symlink protection, path traversal prevention, resource limits
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { RESOURCE_LIMITS } = require('./ioc-data');

// Track scan resources
let scanStartTime = 0;
let filesScanned = 0;
let memorySamples = [];

/**
 * Initialize scan resource tracking
 */
function initScanResources() {
  scanStartTime = Date.now();
  filesScanned = 0;
  memorySamples = [];
}

/**
 * Check if resource limits are exceeded
 * @returns {Object|null} Limit info if exceeded, null if OK
 */
function checkResourceLimits() {
  // Time limit
  const elapsed = Date.now() - scanStartTime;
  if (elapsed > RESOURCE_LIMITS.maxScanDuration) {
    return { type: 'time', elapsed, limit: RESOURCE_LIMITS.maxScanDuration };
  }
  
  // Memory limit
  const memUsage = process.memoryUsage();
  const memMB = memUsage.heapUsed / (1024 * 1024);
  if (memMB > RESOURCE_LIMITS.maxMemoryMB) {
    return { type: 'memory', used: memMB, limit: RESOURCE_LIMITS.maxMemoryMB };
  }
  
  // File count limit
  if (filesScanned > RESOURCE_LIMITS.maxFilesPerDir) {
    return { type: 'files', count: filesScanned, limit: RESOURCE_LIMITS.maxFilesPerDir };
  }
  
  return null;
}

/**
 * Increment files scanned counter
 */
function incrementFilesScanned() {
  filesScanned++;
}

/**
 * Check if path is safe (no symlink attacks, no path traversal)
 * @param {string} targetPath - Path to check
 * @param {string} rootDir - Root directory (should not escape)
 * @returns {Object} { safe: boolean, reason?: string }
 */
function isPathSafe(targetPath, rootDir) {
  try {
    // Normalize paths
    const normalizedTarget = path.normalize(targetPath);
    const normalizedRoot = path.normalize(rootDir);
    
    // Check path length
    if (normalizedTarget.length > RESOURCE_LIMITS.maxPathLength) {
      return { safe: false, reason: 'Path too long' };
    }
    
    // Check for null bytes (path traversal attack)
    if (normalizedTarget.includes('\0')) {
      return { safe: false, reason: 'Null byte in path' };
    }
    
    // Resolve real path (follows symlinks)
    let realPath;
    try {
      realPath = fs.realpathSync(normalizedTarget);
    } catch (e) {
      // Path doesn't exist or can't be resolved - OK to continue
      realPath = normalizedTarget;
    }
    
    // Check if real path is within root
    const realRoot = fs.realpathSync(normalizedRoot);
    if (!realPath.startsWith(realRoot) && !normalizedTarget.startsWith(normalizedRoot)) {
      return { safe: false, reason: 'Path escapes root directory (possible symlink attack)' };
    }
    
    return { safe: true };
  } catch (error) {
    return { safe: false, reason: error.message };
  }
}

/**
 * Check if file is safe to read
 * @param {string} filePath - File path
 * @param {string} rootDir - Root directory
 * @returns {Object} { safe: boolean, reason?: string }
 */
function isFileSafe(filePath, rootDir) {
  // Check path safety first
  const pathCheck = isPathSafe(filePath, rootDir);
  if (!pathCheck.safe) {
    return pathCheck;
  }
  
  try {
    const stats = fs.lstatSync(filePath);
    
    // Check if it's a symlink
    if (stats.isSymbolicLink()) {
      // Resolve and check target
      const target = fs.readlinkSync(filePath);
      const resolvedTarget = path.resolve(path.dirname(filePath), target);
      const targetCheck = isPathSafe(resolvedTarget, rootDir);
      if (!targetCheck.safe) {
        return { safe: false, reason: `Symlink points outside root: ${target}` };
      }
    }
    
    // Check file size
    if (stats.size > RESOURCE_LIMITS.maxFileSize) {
      return { safe: false, reason: `File too large: ${(stats.size / (1024 * 1024)).toFixed(2)}MB` };
    }
    
    return { safe: true };
  } catch (error) {
    return { safe: false, reason: error.message };
  }
}

/**
 * Calculate SHA256 hash of a file
 * @param {string} filePath - File path
 * @returns {string|null} Hash string or null on error
 */
function calculateFileHash(filePath) {
  try {
    const content = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(content).digest('hex');
  } catch (error) {
    return null;
  }
}

/**
 * Sanitize string for CSV output (prevent CSV injection)
 * @param {string} value - Value to sanitize
 * @returns {string} Sanitized value
 */
function sanitizeForCSV(value) {
  if (typeof value !== 'string') {
    value = String(value);
  }
  
  // Remove or escape dangerous characters that could trigger formula injection
  const dangerousChars = ['=', '+', '-', '@', '\t', '\r', '\n'];
  let sanitized = value;
  
  // If starts with dangerous char, prefix with single quote
  if (dangerousChars.some(char => sanitized.startsWith(char))) {
    sanitized = "'" + sanitized;
  }
  
  // Escape double quotes and wrap in quotes if contains comma
  if (sanitized.includes('"') || sanitized.includes(',') || sanitized.includes('\n')) {
    sanitized = '"' + sanitized.replace(/"/g, '""') + '"';
  }
  
  return sanitized;
}

/**
 * Redact sensitive information from strings
 * @param {string} text - Text to redact
 * @returns {string} Redacted text
 */
function redactSensitive(text) {
  if (typeof text !== 'string') return text;
  
  // Patterns to redact
  const patterns = [
    // API keys and tokens
    { pattern: /(api[_-]?key|apikey)['":\s]*['"]?([a-zA-Z0-9_-]{20,})/gi, replace: '$1: [REDACTED]' },
    { pattern: /(token|secret|password|credential)['":\s]*['"]?([a-zA-Z0-9_-]{8,})/gi, replace: '$1: [REDACTED]' },
    { pattern: /(AKIA[A-Z0-9]{16})/g, replace: '[AWS_KEY_REDACTED]' },
    { pattern: /(ghp_[a-zA-Z0-9]{36})/g, replace: '[GITHUB_TOKEN_REDACTED]' },
    { pattern: /(npm_[a-zA-Z0-9]{36})/g, replace: '[NPM_TOKEN_REDACTED]' },
    // User home paths
    { pattern: /\/Users\/[^/\s]+/g, replace: '/Users/[REDACTED]' },
    { pattern: /\/home\/[^/\s]+/g, replace: '/home/[REDACTED]' },
    { pattern: /C:\\Users\\[^\\]+/gi, replace: 'C:\\Users\\[REDACTED]' },
  ];
  
  let redacted = text;
  for (const { pattern, replace } of patterns) {
    redacted = redacted.replace(pattern, replace);
  }
  
  return redacted;
}

/**
 * Create safe temp directory for operations
 * @returns {string} Temp directory path
 */
function createSafeTempDir() {
  const os = require('os');
  const tempBase = os.tmpdir();
  const tempDir = path.join(tempBase, `shai-hulud-scan-${crypto.randomBytes(8).toString('hex')}`);
  fs.mkdirSync(tempDir, { recursive: true, mode: 0o700 });
  return tempDir;
}

/**
 * Cleanup temp directory
 * @param {string} tempDir - Temp directory to clean
 */
function cleanupTempDir(tempDir) {
  try {
    fs.rmSync(tempDir, { recursive: true, force: true });
  } catch (e) {
    // Ignore cleanup errors
  }
}

module.exports = {
  initScanResources,
  checkResourceLimits,
  incrementFilesScanned,
  isPathSafe,
  isFileSafe,
  calculateFileHash,
  sanitizeForCSV,
  redactSensitive,
  createSafeTempDir,
  cleanupTempDir,
};

