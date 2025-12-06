/**
 * Lockfile parsers for various package managers
 */

const fs = require('fs');
const path = require('path');

/**
 * Parse package.json file
 * @param {string} filePath - Path to package.json
 * @returns {Object} Parsed dependencies
 */
function parsePackageJson(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const pkg = JSON.parse(content);
    const dependencies = {};
    
    // Collect all dependency types
    const depTypes = [
      'dependencies',
      'devDependencies',
      'peerDependencies',
      'optionalDependencies',
      'bundledDependencies',
      'bundleDependencies'
    ];
    
    for (const depType of depTypes) {
      if (pkg[depType]) {
        if (Array.isArray(pkg[depType])) {
          // bundledDependencies is an array
          for (const dep of pkg[depType]) {
            dependencies[dep] = { version: '*', type: depType };
          }
        } else {
          for (const [name, version] of Object.entries(pkg[depType])) {
            dependencies[name] = { version, type: depType };
          }
        }
      }
    }
    
    // Extract scripts for malicious script detection
    const scripts = pkg.scripts || {};
    
    return { dependencies, scripts, raw: pkg };
  } catch (error) {
    return { dependencies: {}, scripts: {}, raw: {}, error: error.message };
  }
}

/**
 * Parse package-lock.json file (npm)
 * @param {string} filePath - Path to package-lock.json
 * @returns {Object} Parsed dependencies
 */
function parsePackageLockJson(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const lockfile = JSON.parse(content);
    const dependencies = {};
    
    // Handle npm lockfile v3 format (packages object)
    if (lockfile.packages) {
      for (const [pkgPath, pkgInfo] of Object.entries(lockfile.packages)) {
        if (pkgPath === '') continue; // Skip root package
        
        // Extract package name from path (node_modules/package-name)
        const parts = pkgPath.split('node_modules/');
        const name = parts[parts.length - 1];
        
        if (name && pkgInfo.version) {
          dependencies[name] = {
            version: pkgInfo.version,
            resolved: pkgInfo.resolved,
            integrity: pkgInfo.integrity
          };
        }
      }
    }
    
    // Handle npm lockfile v1/v2 format (dependencies object)
    if (lockfile.dependencies) {
      const extractDeps = (deps, prefix = '') => {
        for (const [name, info] of Object.entries(deps)) {
          const fullName = prefix ? `${prefix}/${name}` : name;
          dependencies[name] = {
            version: info.version,
            resolved: info.resolved,
            integrity: info.integrity
          };
          
          // Handle nested dependencies
          if (info.dependencies) {
            extractDeps(info.dependencies, name);
          }
        }
      };
      extractDeps(lockfile.dependencies);
    }
    
    return { dependencies, raw: lockfile };
  } catch (error) {
    return { dependencies: {}, raw: {}, error: error.message };
  }
}

/**
 * Parse yarn.lock file
 * @param {string} filePath - Path to yarn.lock
 * @returns {Object} Parsed dependencies
 */
function parseYarnLock(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const dependencies = {};
    
    // Simple yarn.lock parser
    // Format: "package@version": followed by indented info
    const lines = content.split('\n');
    let currentPackage = null;
    let currentVersion = null;
    
    for (const line of lines) {
      // Skip comments and empty lines
      if (line.startsWith('#') || line.trim() === '') continue;
      
      // Check for package definition (not indented, ends with :)
      if (!line.startsWith(' ') && line.includes('@') && line.endsWith(':')) {
        // Extract package name (remove quotes and version specifier)
        const match = line.match(/^"?([^@]+)@/);
        if (match) {
          currentPackage = match[1].replace(/"/g, '');
        }
      }
      
      // Check for version line
      if (line.trim().startsWith('version ')) {
        currentVersion = line.trim().replace('version ', '').replace(/"/g, '');
        if (currentPackage && currentVersion) {
          dependencies[currentPackage] = { version: currentVersion };
        }
      }
    }
    
    return { dependencies, raw: content };
  } catch (error) {
    return { dependencies: {}, raw: '', error: error.message };
  }
}

/**
 * Parse pnpm-lock.yaml file
 * @param {string} filePath - Path to pnpm-lock.yaml
 * @returns {Object} Parsed dependencies
 */
function parsePnpmLock(filePath) {
  try {
    // Try to use the yaml package if available
    let yaml;
    try {
      yaml = require('yaml');
    } catch {
      // Fallback to simple parsing if yaml is not available
      return parsePnpmLockSimple(filePath);
    }
    
    const content = fs.readFileSync(filePath, 'utf-8');
    const lockfile = yaml.parse(content);
    const dependencies = {};
    
    // Handle different pnpm lockfile versions
    if (lockfile.packages) {
      for (const [pkgPath, pkgInfo] of Object.entries(lockfile.packages)) {
        // Extract package name and version from path
        // Format: /package-name@version or /@scope/package-name@version
        const match = pkgPath.match(/^\/?(@?[^@]+)@(.+)$/);
        if (match) {
          const [, name, version] = match;
          dependencies[name] = { version, ...pkgInfo };
        }
      }
    }
    
    // Handle dependencies field
    if (lockfile.dependencies) {
      for (const [name, info] of Object.entries(lockfile.dependencies)) {
        if (typeof info === 'string') {
          dependencies[name] = { version: info };
        } else if (info.version) {
          dependencies[name] = { version: info.version };
        }
      }
    }
    
    // Handle devDependencies field
    if (lockfile.devDependencies) {
      for (const [name, info] of Object.entries(lockfile.devDependencies)) {
        if (typeof info === 'string') {
          dependencies[name] = { version: info };
        } else if (info.version) {
          dependencies[name] = { version: info.version };
        }
      }
    }
    
    return { dependencies, raw: lockfile };
  } catch (error) {
    return { dependencies: {}, raw: {}, error: error.message };
  }
}

/**
 * Simple pnpm-lock.yaml parser (fallback when yaml package is not available)
 * @param {string} filePath - Path to pnpm-lock.yaml
 * @returns {Object} Parsed dependencies
 */
function parsePnpmLockSimple(filePath) {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const dependencies = {};
    
    // Very simple regex-based extraction
    const packageRegex = /^\s*['"]?(@?[^'":@\s]+(?:\/[^'":@\s]+)?)['"]?:\s*(\d+\.\d+\.\d+)/gm;
    let match;
    
    while ((match = packageRegex.exec(content)) !== null) {
      const [, name, version] = match;
      if (name && version) {
        dependencies[name] = { version };
      }
    }
    
    return { dependencies, raw: content };
  } catch (error) {
    return { dependencies: {}, raw: '', error: error.message };
  }
}

/**
 * Parse npm-shrinkwrap.json file
 * @param {string} filePath - Path to npm-shrinkwrap.json
 * @returns {Object} Parsed dependencies
 */
function parseNpmShrinkwrap(filePath) {
  // Same format as package-lock.json
  return parsePackageLockJson(filePath);
}

/**
 * Find all lockfiles in a directory
 * @param {string} dir - Directory to search
 * @returns {Array} Array of lockfile paths and types
 */
function findLockfiles(dir) {
  const lockfiles = [];
  const lockfileNames = {
    'package.json': 'package.json',
    'package-lock.json': 'package-lock.json',
    'yarn.lock': 'yarn.lock',
    'pnpm-lock.yaml': 'pnpm-lock.yaml',
    'npm-shrinkwrap.json': 'npm-shrinkwrap.json'
  };
  
  for (const [filename, type] of Object.entries(lockfileNames)) {
    const filePath = path.join(dir, filename);
    if (fs.existsSync(filePath)) {
      lockfiles.push({ path: filePath, type });
    }
  }
  
  return lockfiles;
}

/**
 * Parse any lockfile by type
 * @param {string} filePath - Path to lockfile
 * @param {string} type - Type of lockfile
 * @returns {Object} Parsed dependencies
 */
function parseLockfile(filePath, type) {
  switch (type) {
    case 'package.json':
      return parsePackageJson(filePath);
    case 'package-lock.json':
      return parsePackageLockJson(filePath);
    case 'yarn.lock':
      return parseYarnLock(filePath);
    case 'pnpm-lock.yaml':
      return parsePnpmLock(filePath);
    case 'npm-shrinkwrap.json':
      return parseNpmShrinkwrap(filePath);
    default:
      return { dependencies: {}, error: `Unknown lockfile type: ${type}` };
  }
}

module.exports = {
  parsePackageJson,
  parsePackageLockJson,
  parseYarnLock,
  parsePnpmLock,
  parseNpmShrinkwrap,
  findLockfiles,
  parseLockfile
};

