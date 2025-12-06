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
    name: 'hemachandsai',
    url: 'https://raw.githubusercontent.com/nicolo-ribaudo/npm-malicious-packages-feed/main/packages.json',
    fallback: 'hemachandsai-packages.json',
    parser: parseHemachandsaiFormat,
  },
  {
    name: 'wiz-packages',
    url: 'https://raw.githubusercontent.com/wiz-sec-public/shai-hulud-iocs/main/packages.json',
    fallback: 'wiz-packages.json',
    parser: parseWizFormat,
  },
];

/**
 * Parse Hemachandsai format packages
 */
function parseHemachandsaiFormat(data) {
  const packages = new Set();
  if (Array.isArray(data)) {
    for (const item of data) {
      if (item.name) packages.add(item.name);
      if (item.package) packages.add(item.package);
    }
  } else if (data.packages) {
    for (const pkg of data.packages) {
      if (typeof pkg === 'string') packages.add(pkg);
      else if (pkg.name) packages.add(pkg.name);
    }
  }
  return packages;
}

/**
 * Parse Wiz Research format packages
 */
function parseWizFormat(data) {
  const packages = new Set();
  if (Array.isArray(data)) {
    for (const item of data) {
      if (item.name) packages.add(item.name);
      if (item.package) packages.add(item.package);
    }
  } else if (data.packages) {
    for (const pkg of data.packages) {
      if (typeof pkg === 'string') packages.add(pkg);
      else if (pkg.name) packages.add(pkg.name);
    }
  } else if (data.compromised_packages) {
    for (const pkg of data.compromised_packages) {
      if (typeof pkg === 'string') packages.add(pkg);
      else if (pkg.name) packages.add(pkg.name);
    }
  }
  return packages;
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
 * @returns {Promise<Set>} Combined set of compromised packages
 */
async function fetchAllIOCs(options = {}) {
  const { noCache = false, verbose = false } = options;
  const allPackages = new Set();
  const results = {
    sources: [],
    totalPackages: 0,
    fetchedAt: new Date().toISOString(),
  };
  
  for (const source of IOC_SOURCES) {
    let packages = new Set();
    let fromCache = false;
    
    // Check cache first (unless bypassed)
    if (!noCache && isCacheValid(source.fallback)) {
      const cached = readFallback(source.fallback);
      if (cached) {
        packages = source.parser(cached);
        fromCache = true;
        if (verbose) {
          console.log(`  [CACHE] ${source.name}: ${packages.size} packages`);
        }
      }
    }
    
    // Fetch fresh if not cached
    if (packages.size === 0) {
      try {
        if (verbose) {
          console.log(`  [FETCH] ${source.name}: ${source.url}`);
        }
        const data = await fetchUrl(source.url);
        packages = source.parser(data);
        writeFallback(source.fallback, data);
        if (verbose) {
          console.log(`  [OK] ${source.name}: ${packages.size} packages`);
        }
      } catch (error) {
        // Try fallback
        const fallbackData = readFallback(source.fallback);
        if (fallbackData) {
          packages = source.parser(fallbackData);
          fromCache = true;
          if (verbose) {
            console.log(`  [FALLBACK] ${source.name}: ${packages.size} packages (${error.message})`);
          }
        } else if (verbose) {
          console.log(`  [FAILED] ${source.name}: ${error.message}`);
        }
      }
    }
    
    // Add to combined set
    for (const pkg of packages) {
      allPackages.add(pkg);
    }
    
    results.sources.push({
      name: source.name,
      count: packages.size,
      fromCache,
    });
  }
  
  results.totalPackages = allPackages.size;
  
  return { packages: allPackages, results };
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
      const packages = source.parser(data);
      writeFallback(source.fallback, data);
      console.log(`  ✓ Saved ${packages.size} packages to ${source.fallback}`);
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

