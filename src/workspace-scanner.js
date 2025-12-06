/**
 * Workspace and Monorepo scanner
 * Supports: Lerna, Nx, Turborepo, pnpm workspaces, Yarn workspaces
 */

const fs = require('fs');
const path = require('path');

/**
 * Find all workspace packages in a monorepo
 * @param {string} rootDir - Root directory of the monorepo
 * @returns {Array} Array of workspace package paths
 */
function findWorkspacePackages(rootDir) {
  const packages = [rootDir]; // Always include root
  
  // Check for different workspace configurations
  const packageJsonPath = path.join(rootDir, 'package.json');
  
  if (fs.existsSync(packageJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));
      
      // Yarn/npm workspaces
      if (pkg.workspaces) {
        const workspacePatterns = Array.isArray(pkg.workspaces) 
          ? pkg.workspaces 
          : pkg.workspaces.packages || [];
        
        for (const pattern of workspacePatterns) {
          packages.push(...expandGlobPattern(rootDir, pattern));
        }
      }
    } catch (error) {
      // Ignore parse errors
    }
  }
  
  // Check for Lerna
  const lernaPath = path.join(rootDir, 'lerna.json');
  if (fs.existsSync(lernaPath)) {
    try {
      const lerna = JSON.parse(fs.readFileSync(lernaPath, 'utf-8'));
      const lernaPackages = lerna.packages || ['packages/*'];
      
      for (const pattern of lernaPackages) {
        packages.push(...expandGlobPattern(rootDir, pattern));
      }
    } catch (error) {
      // Ignore parse errors
    }
  }
  
  // Check for pnpm workspaces
  const pnpmWorkspacePath = path.join(rootDir, 'pnpm-workspace.yaml');
  if (fs.existsSync(pnpmWorkspacePath)) {
    try {
      const content = fs.readFileSync(pnpmWorkspacePath, 'utf-8');
      // Simple YAML parsing for packages array
      const packagesMatch = content.match(/packages:\s*\n((?:\s*-\s*.+\n?)+)/);
      if (packagesMatch) {
        const packageLines = packagesMatch[1].split('\n');
        for (const line of packageLines) {
          const match = line.match(/^\s*-\s*['"]?([^'"]+)['"]?\s*$/);
          if (match && match[1]) {
            packages.push(...expandGlobPattern(rootDir, match[1].trim()));
          }
        }
      }
    } catch (error) {
      // Ignore parse errors
    }
  }
  
  // Check for Nx
  const nxPath = path.join(rootDir, 'nx.json');
  if (fs.existsSync(nxPath)) {
    // Nx typically uses apps/, libs/, packages/ directories
    const nxDirs = ['apps', 'libs', 'packages'];
    for (const dir of nxDirs) {
      const dirPath = path.join(rootDir, dir);
      if (fs.existsSync(dirPath)) {
        packages.push(...getSubdirectories(dirPath));
      }
    }
  }
  
  // Check for Turborepo
  const turboPath = path.join(rootDir, 'turbo.json');
  if (fs.existsSync(turboPath)) {
    // Turborepo typically uses packages/ or apps/ directories
    const turboDirs = ['apps', 'packages'];
    for (const dir of turboDirs) {
      const dirPath = path.join(rootDir, dir);
      if (fs.existsSync(dirPath)) {
        packages.push(...getSubdirectories(dirPath));
      }
    }
  }
  
  // Remove duplicates
  return [...new Set(packages)];
}

/**
 * Expand a simple glob pattern to actual directories
 * @param {string} rootDir - Root directory
 * @param {string} pattern - Glob pattern (supports simple * and **)
 * @returns {Array} Array of matching directories
 */
function expandGlobPattern(rootDir, pattern) {
  const results = [];
  
  // Handle negation patterns (skip them)
  if (pattern.startsWith('!')) {
    return results;
  }
  
  // Remove leading ./ if present
  pattern = pattern.replace(/^\.\//, '');
  
  // Handle simple patterns like 'packages/*' or 'packages/**'
  if (pattern.includes('*')) {
    const basePath = pattern.split('*')[0].replace(/\/$/, '');
    const fullBasePath = path.join(rootDir, basePath);
    
    if (fs.existsSync(fullBasePath) && fs.statSync(fullBasePath).isDirectory()) {
      results.push(...getSubdirectories(fullBasePath));
    }
  } else {
    // Direct path
    const fullPath = path.join(rootDir, pattern);
    if (fs.existsSync(fullPath) && fs.statSync(fullPath).isDirectory()) {
      results.push(fullPath);
    }
  }
  
  return results;
}

/**
 * Get all subdirectories of a directory
 * @param {string} dir - Directory path
 * @returns {Array} Array of subdirectory paths
 */
function getSubdirectories(dir) {
  const results = [];
  
  try {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    
    for (const entry of entries) {
      if (entry.isDirectory() && !entry.name.startsWith('.')) {
        const fullPath = path.join(dir, entry.name);
        
        // Check if it's a package (has package.json)
        if (fs.existsSync(path.join(fullPath, 'package.json'))) {
          results.push(fullPath);
        }
      }
    }
  } catch (error) {
    // Ignore errors
  }
  
  return results;
}

/**
 * Recursively find all package.json files in a directory
 * @param {string} dir - Directory to search
 * @param {number} maxDepth - Maximum search depth
 * @returns {Array} Array of directories containing package.json
 */
function findAllPackageJsonDirs(dir, maxDepth = 5) {
  const results = [];
  
  const search = (currentDir, depth) => {
    if (depth > maxDepth) return;
    
    try {
      // Check if current directory has package.json
      if (fs.existsSync(path.join(currentDir, 'package.json'))) {
        results.push(currentDir);
      }
      
      const entries = fs.readdirSync(currentDir, { withFileTypes: true });
      
      for (const entry of entries) {
        if (entry.isDirectory() && 
            !entry.name.startsWith('.') && 
            entry.name !== 'node_modules' &&
            entry.name !== 'dist' &&
            entry.name !== 'build' &&
            entry.name !== 'coverage') {
          search(path.join(currentDir, entry.name), depth + 1);
        }
      }
    } catch (error) {
      // Ignore errors
    }
  };
  
  search(dir, 0);
  return results;
}

module.exports = {
  findWorkspacePackages,
  expandGlobPattern,
  getSubdirectories,
  findAllPackageJsonDirs
};

