# Shai-Hulud v2 High-Precision Scanner

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](https://github.com/your-repo/shai-hulud-v2-scanner)
[![Node.js](https://img.shields.io/badge/node-%3E%3D14.0.0-green.svg)](https://nodejs.org/)
[![License](https://img.shields.io/badge/license-MIT-brightgreen.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-orange.svg)](#)
[![Security Hardened](https://img.shields.io/badge/security-hardened-red.svg)](#security-hardening)

A **high-precision forensic auditing tool** designed to detect the Shai-Hulud 1.0/2.0 (and related) npm supply chain attacks. It scans local caches, global installations, and project directories against IOCs (Indicators of Compromise) from Wiz Research and community threat intelligence feeds.

## 🛡️ Security Hardening (v2.0)

This scanner includes advanced security protections:

- **Symlink & Path Traversal Protection** - Prevents malicious symlinks and directory escapes
- **Resource Limits** - Enforces max memory, file count, and scan duration
- **CSV Injection Prevention** - All CSV reports are sanitized
- **Sensitive Data Redaction** - API keys and user info are never exposed in reports
- **Graceful Shutdown** - Generates partial reports if interrupted

## 🔍 Detection Capabilities

| Category | Detection Types |
|----------|-----------------|
| **Forensic Files** | `setup_bun.js`, `bun_environment.js`, `truffleSecrets.json`, `actionsSecrets.json` |
| **Compromised Packages** | 790+ known compromised packages from Zapier, PostHog, CrowdStrike, Anthropic, etc. |
| **Malicious Workflows** | `discussion.yml`, `formatter_*.yml`, SHA1HULUD runner configs |
| **Behavioral Analysis** | Remote code execution, obfuscation, code injection, privilege escalation |
| **Credential Theft** | TruffleHog activity, secrets exfiltration, token harvesting |
| **System Caches** | npm, yarn, pnpm, nvm cache infections |

## 📦 Installation

**Zero dependencies!** Just download and run.

```bash
# Clone the repository
git clone https://github.com/your-repo/shai-hulud-v2-scanner.git
cd shai-hulud-v2-scanner

# Or download scan.js directly
curl -O https://raw.githubusercontent.com/your-repo/shai-hulud-v2-scanner/main/src/scanner.js
```

## 🚀 Usage

### Basic Scan

```bash
# Scan current directory
node src/scanner.js

# Scan specific project
node src/scanner.js /path/to/project
```

### Full System Scan

```bash
# Scan project + system caches (npm, yarn, pnpm, nvm)
node src/scanner.js /path/to/project --full-scan
```

### Deep Analysis

```bash
# Deep scan with behavioral analysis (slower but more thorough)
node src/scanner.js /path/to/project --deep --verbose
```

### CI/CD Integration

```bash
# SARIF output for GitHub Security
node src/scanner.js . --sarif > results.sarif

# Fail only on critical findings
node src/scanner.js . --fail-on=critical

# JSON output
node src/scanner.js . --json > results.json

# CSV report
node src/scanner.js . --csv=report.csv
```

## ⚙️ Options

| Option | Description |
|--------|-------------|
| `-h, --help` | Show help message |
| `-v, --verbose` | Enable verbose output |
| `-q, --quiet` | Suppress detailed output |
| `-j, --json` | Output as JSON |
| `--sarif` | Output in SARIF format |
| `--no-color` | Disable colored output |
| `--no-cache` | Bypass IOC cache, fetch fresh data |
| `--full-scan` | Scan system caches + project |
| `--deep` | Deep analysis of all files |
| `--depth=N` | Maximum directory depth (default: 20) |
| `--fail-on=LEVEL` | Exit with error on: `critical`, `high`, `medium` |
| `--csv=FILE` | Save CSV report to file |

## 📊 Detection Types & Severity

### Critical Severity
| Type | Description |
|------|-------------|
| `FORENSIC_MATCH` | Exact match on known malicious file |
| `WILDCARD_MATCH` | Pattern match on suspicious file |
| `LOCKFILE_HIT` | Compromised package in lockfile |
| `HASH_MATCH` | Known malicious file hash |
| `MALICIOUS_WORKFLOW` | Malicious GitHub workflow |

### High Severity
| Type | Description |
|------|-------------|
| `BEHAVIORAL_HIGH` | High confidence malicious behavior |
| `SUSPICIOUS_RUNNER` | Suspicious self-hosted runner (SHA1HULUD) |
| `CACHE_INFECTION` | Malware in system cache |

### Medium Severity
| Type | Description |
|------|-------------|
| `BEHAVIORAL_MEDIUM` | Medium confidence suspicious behavior |

## 🔬 Behavioral Indicators

The scanner detects these malicious patterns in install scripts:

| Indicator | Pattern |
|-----------|---------|
| `REMOTE_CODE_EXEC` | `curl \| sh`, `wget \| bash`, subshell execution |
| `OBFUSCATION` | Base64/hex decoding, `eval(atob())`, `String.fromCharCode` |
| `CODE_INJECTION` | `eval()`, `new Function()`, `child_process` |
| `SHAI_HULUD` | References to loader/payload artifacts |
| `PERSISTENCE` | CI/CD workflow backdoors |
| `PRIV_ESC` | Docker `--privileged`, sudoers modification |
| `BACKDOOR` | `nc`, `socat`, reverse shells |
| `EXFIL_ATTEMPT` | GitHub API, webhooks, artifact uploads |
| `CREDENTIAL_ACCESS` | Token harvesting, `.npmrc`, `.ssh` access |

## 🤖 CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  shai-hulud-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'
      
      - name: Download Scanner
        run: |
          curl -sL https://raw.githubusercontent.com/your-repo/shai-hulud-v2-scanner/main/src/scanner.js -o scanner.js
          curl -sL https://raw.githubusercontent.com/your-repo/shai-hulud-v2-scanner/main/src/compromised-packages.js -o compromised-packages.js
          # ... download other required modules
      
      - name: Run Shai-Hulud Scanner
        run: node scanner.js . --sarif > results.sarif
        continue-on-error: true
      
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: results.sarif
```

### GitLab CI

```yaml
shai-hulud-scan:
  image: node:20-slim
  script:
    - node src/scanner.js . --json > results.json
  artifacts:
    reports:
      sast: results.json
    when: always
```

## 🔄 Updating IOC Data

Keep your offline fallback files current:

```bash
node update-fallbacks.js
```

This downloads the latest threat intelligence from:
- Wiz Research IOC feed
- Community malicious packages database

## 🚨 Emergency Response

If **FORENSIC_MATCH** or **LOCKFILE_HIT** is found:

### 1. Immediate Actions

```bash
# Stop all package managers
killall -9 node npm yarn pnpm 2>/dev/null

# Clear all caches
npm cache clean --force
yarn cache clean --all
pnpm store prune
rm -rf node_modules
```

### 2. Check for Backdoors

```bash
# Look for malicious workflows
find .github/workflows -name "discussion.yaml" 2>/dev/null
find .github/workflows -name "formatter_*.yml" 2>/dev/null

# Check for SHA1HULUD runners
# Visit: https://github.com/<org>/<repo>/settings/actions/runners
```

### 3. Rotate ALL Credentials

The malware targets:
- **GitHub**: PATs, deploy keys, Actions secrets
- **Cloud**: AWS (AKIA keys), GCP, Azure tokens
- **npm**: Registry tokens, `.npmrc` credentials
- **Environment**: All API keys, database passwords
- **SSH**: Regenerate all SSH keys

### 4. Search for Exposed Secrets

```bash
# Your secrets may be published to other victims' repos
# Search GitHub: "Shai-Hulud" OR "SHA1-HULUD" "<your-org>"
```

### 5. Clean and Rebuild

```bash
# Remove lockfiles
rm -f package-lock.json yarn.lock npm-shrinkwrap.json

# Remove malicious package from package.json (manually)

# Reinstall
npm install

# Verify clean
find . -type f \( -name "setup_bun.js" -o -name "bun_environment.js" \)
```

## ⚠️ Understanding LOCKFILE_HIT Risk

When found in **both project and cache**:

1. **Automatic Reinfection** - Every `npm install` reinstalls malware
2. **Team-Wide Exposure** - All developers who clone get infected
3. **CI/CD Compromise** - Every pipeline run executes malware
4. **Container Builds** - Every Docker build is compromised

**The lockfile acts as a time bomb!**

## 📈 Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No issues found |
| 1 | High severity issues |
| 2 | Critical severity issues |

## 🔗 References

- [Netskope: Shai-Hulud 2.0 Analysis](https://www.netskope.com/blog/shai-hulud-2-0-aggressive-automated-one-of-fastest-spreading-npm-supply-chain-attacks-ever-observed)
- [Wiz Research: Shai-Hulud 2.0 Ongoing Attack](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack-on-npm-ecosystem)
- [CyberDracula Scanner](https://github.com/CyberDracula/shai-hulud-2-scanner)
- [Socket.dev npm Security](https://socket.dev/)

## 📝 License

MIT

## ⚠️ Disclaimer

This tool is provided "as-is" to assist in detection. It relies on public IOCs from Wiz Research and community feeds. False negatives are possible if attackers change file names or package versions. Always perform manual verification on critical systems.

## 🤝 Contributing

Contributions welcome! Please submit:
- New IOCs and compromised packages
- Improved detection patterns
- False positive reports
- Bug fixes

## 🙏 Credits

- [Wiz Research](https://www.wiz.io/) - Threat intelligence
- [CyberDracula](https://github.com/CyberDracula/shai-hulud-2-scanner) - Original scanner inspiration
- [Netskope Threat Labs](https://www.netskope.com/) - Attack analysis
- Community contributors
