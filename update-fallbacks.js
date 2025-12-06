#!/usr/bin/env node

/**
 * Update IOC fallback files
 * Downloads the latest threat intelligence from IOC sources
 */

const { updateFallbacks } = require('./src/ioc-fetcher');

updateFallbacks(true).catch(err => {
  console.error('Error updating fallbacks:', err.message);
  process.exit(1);
});

