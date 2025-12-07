/**
 * Dynamic IOC Fetcher with caching and fallback support
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

const CACHE_DIR = path.join(__dirname, '..', 'fallback');
const CACHE_TTL = 24 * 60 * 60 * 1000; // 24 hours cache TTL

// IOC source URLs
const IOC_SOURCES = [
  {
    name: 'gensecaihq',
    url: 'https://raw.githubusercontent.com/gensecaihq/Shai-Hulud-2.0-Detector/main/compromised-packages.json',
    fallback: 'gensecaihq-packages.json',
    parser: parseGensecaihqFormat,
  },
];

/**
 * Parse gensecaihq compromised-packages.json format
 * Returns full data including packages, indicators, and metadata
 */
function parseGensecaihqFormat(data) {
  const packages = new Map(); // name -> {severity, affectedVersions}
  const packageNames = new Set();
  
  if (data.packages && Array.isArray(data.packages)) {
    for (const pkg of data.packages) {
      if (pkg.name) {
        packageNames.add(pkg.name);
        packages.set(pkg.name, {
          severity: pkg.severity || 'critical',
          affectedVersions: pkg.affectedVersions || [],
        });
      }
    }
  }
  
  return {
    packages: packageNames,
    packageDetails: packages,
    indicators: data.indicators || {},
    attackInfo: data.attackInfo || {},
    version: data.version || 'unknown',
    lastUpdated: data.lastUpdated || null,
    dataSource: data.dataSource || {},
  };
}

/**
 * Fetch data from URL with timeout
 */
function fetchUrl(url, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const protocol = url.startsWith('https') ? https : http;
    
    const req = protocol.get(url, { timeout }, (res) => {
      if (res.statusCode === 301 || res.statusCode === 302) {
        // Follow redirect
        fetchUrl(res.headers.location, timeout).then(resolve).catch(reject);
        return;
      }
      
      if (res.statusCode !== 200) {
        reject(new Error(`HTTP ${res.statusCode}`));
        return;
      }
      
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          reject(new Error('Invalid JSON'));
        }
      });
    });
    
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Timeout'));
    });
  });
}

/**
 * Read fallback file
 */
function readFallback(filename) {
  const filepath = path.join(CACHE_DIR, filename);
  try {
    if (fs.existsSync(filepath)) {
      const content = fs.readFileSync(filepath, 'utf-8');
      return JSON.parse(content);
    }
  } catch (e) {
    // Ignore errors
  }
  return null;
}

/**
 * Write to fallback cache
 */
function writeFallback(filename, data) {
  try {
    if (!fs.existsSync(CACHE_DIR)) {
      fs.mkdirSync(CACHE_DIR, { recursive: true });
    }
    const filepath = path.join(CACHE_DIR, filename);
    fs.writeFileSync(filepath, JSON.stringify(data, null, 2));
  } catch (e) {
    // Ignore write errors
  }
}

/**
 * Check if cache is still valid
 */
function isCacheValid(filename) {
  const filepath = path.join(CACHE_DIR, filename);
  try {
    if (fs.existsSync(filepath)) {
      const stats = fs.statSync(filepath);
      return (Date.now() - stats.mtimeMs) < CACHE_TTL;
    }
  } catch (e) {
    // Ignore errors
  }
  return false;
}

/**
 * Fetch all IOCs from all sources
 * @param {Object} options - Fetch options
 * @returns {Promise<Object>} Combined IOC data with packages, indicators, and metadata
 */
async function fetchAllIOCs(options = {}) {
  const { noCache = false, verbose = false } = options;
  const allPackages = new Set();
  const allPackageDetails = new Map();
  let indicators = {};
  let attackInfo = {};
  let version = 'unknown';
  let lastUpdated = null;
  let dataSource = {};
  
  const results = {
    sources: [],
    totalPackages: 0,
    fetchedAt: new Date().toISOString(),
  };
  
  for (const source of IOC_SOURCES) {
    let parsed = { packages: new Set(), packageDetails: new Map(), indicators: {}, attackInfo: {} };
    let fromCache = false;
    
    // Check cache first (unless bypassed)
    if (!noCache && isCacheValid(source.fallback)) {
      const cached = readFallback(source.fallback);
      if (cached) {
        parsed = source.parser(cached);
        fromCache = true;
        if (verbose) {
          console.log(`  [CACHE] ${source.name}: ${parsed.packages.size} packages`);
        }
      }
    }
    
    // Fetch fresh if not cached
    if (parsed.packages.size === 0) {
      try {
        if (verbose) {
          console.log(`  [FETCH] ${source.name}: ${source.url}`);
        }
        const data = await fetchUrl(source.url);
        parsed = source.parser(data);
        writeFallback(source.fallback, data);
        if (verbose) {
          console.log(`  [OK] ${source.name}: ${parsed.packages.size} packages`);
        }
      } catch (error) {
        // Try fallback
        const fallbackData = readFallback(source.fallback);
        if (fallbackData) {
          parsed = source.parser(fallbackData);
          fromCache = true;
          if (verbose) {
            console.log(`  [FALLBACK] ${source.name}: ${parsed.packages.size} packages (${error.message})`);
          }
        } else if (verbose) {
          console.log(`  [FAILED] ${source.name}: ${error.message}`);
        }
      }
    }
    
    // Merge packages
    for (const pkg of parsed.packages) {
      allPackages.add(pkg);
    }
    for (const [name, details] of parsed.packageDetails) {
      allPackageDetails.set(name, details);
    }
    
    // Use indicators from authoritative source
    if (parsed.indicators && Object.keys(parsed.indicators).length > 0) {
      indicators = parsed.indicators;
    }
    if (parsed.attackInfo) attackInfo = parsed.attackInfo;
    if (parsed.version) version = parsed.version;
    if (parsed.lastUpdated) lastUpdated = parsed.lastUpdated;
    if (parsed.dataSource) dataSource = parsed.dataSource;
    
    results.sources.push({
      name: source.name,
      count: parsed.packages.size,
      fromCache,
    });
  }
  
  results.totalPackages = allPackages.size;
  
  return {
    packages: allPackages,
    packageDetails: allPackageDetails,
    indicators,
    attackInfo,
    version,
    lastUpdated,
    dataSource,
    results,
  };
}

/**
 * Update fallback files with fresh IOC data
 */
async function updateFallbacks(verbose = true) {
  console.log('Updating IOC fallback files...\n');
  
  for (const source of IOC_SOURCES) {
    try {
      console.log(`Fetching ${source.name}...`);
      const data = await fetchUrl(source.url);
      const parsed = source.parser(data);
      writeFallback(source.fallback, data);
      console.log(`  ✓ Saved ${parsed.packages.size} packages to ${source.fallback}`);
      if (parsed.indicators) {
        const indicatorCount = Object.keys(parsed.indicators).length;
        console.log(`  ✓ Loaded ${indicatorCount} indicator categories`);
      }
    } catch (error) {
      console.log(`  ✗ Failed: ${error.message}`);
    }
  }
  
  console.log('\nFallback update complete.');
}

module.exports = {
  fetchAllIOCs,
  updateFallbacks,
  fetchUrl,
  readFallback,
  writeFallback,
  isCacheValid,
  CACHE_DIR,
  IOC_SOURCES,
};

