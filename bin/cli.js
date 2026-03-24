#!/usr/bin/env node
// ==========================================================================
// npm-security-tools CLI
// ==========================================================================
// Thin wrapper that routes subcommands to the appropriate bash scripts.
// Uses execFileSync (not execSync) to avoid shell injection.
// ==========================================================================

'use strict';

const { execFileSync } = require('child_process');
const path = require('path');

const SCRIPTS_DIR = path.join(__dirname, '..');

const COMMANDS = {
  'scan': {
    description: 'Run all detection scanners',
    scripts: ['detect-shai-hulud.sh', 'detect-canisterworm.sh', 'detect-glassworm.sh'],
  },
  'detect-shai-hulud': {
    description: 'Scan for Shai-Hulud 2.0 worm IOCs',
    script: 'detect-shai-hulud.sh',
  },
  'detect-canisterworm': {
    description: 'Scan for CanisterWorm IOCs',
    script: 'detect-canisterworm.sh',
  },
  'detect-glassworm': {
    description: 'Scan for GlassWorm IOCs',
    script: 'detect-glassworm.sh',
  },
  'harden': {
    description: 'Apply npm security hardening',
    script: 'npm-hardening.sh',
  },
  'monitor': {
    description: 'Monitor network during npm operations',
    script: 'monitor-npm-network.sh',
  },
  'ci-check': {
    description: 'Run CI/CD security checks',
    script: 'ci-security-check.sh',
  },
  'freshness': {
    description: 'Check package publish age',
    script: 'check-package-freshness.sh',
  },
  'provenance': {
    description: 'Verify package provenance/signatures',
    script: 'check-provenance.sh',
  },
};

function printUsage() {
  console.log('npm-security-tools - Detect npm supply chain attacks\n');
  console.log('Usage: npm-security-tools <command> [options]\n');
  console.log('Commands:');
  for (const [name, cmd] of Object.entries(COMMANDS)) {
    console.log(`  ${name.padEnd(22)} ${cmd.description}`);
  }
  console.log('\nExamples:');
  console.log('  npx npm-security-tools scan');
  console.log('  npx npm-security-tools detect-glassworm --format json');
  console.log('  npx npm-security-tools harden --apply');
  console.log('  npx npm-security-tools ci-check /path/to/project');
  console.log('  npx npm-security-tools scan --format json');
  console.log('  npx npm-security-tools freshness --min-age 24');
  console.log('  npx npm-security-tools provenance');
  console.log('\nOptions are passed through to the underlying script.');
  console.log('Use <command> --help for command-specific options.');
}

function runScript(scriptName, args) {
  const scriptPath = path.join(SCRIPTS_DIR, scriptName);
  try {
    execFileSync('bash', [scriptPath, ...args], { stdio: 'inherit' });
  } catch (e) {
    // The script exited with a non-zero code (expected for warnings/critical)
    process.exit(e.status || 1);
  }
}

// Parse command
const args = process.argv.slice(2);

if (args.length === 0 || args[0] === '--help' || args[0] === '-h') {
  printUsage();
  process.exit(0);
}

const command = args[0];
const commandArgs = args.slice(1);

if (command === 'scan') {
  // Run all detection scanners
  const cmd = COMMANDS.scan;
  let worstExit = 0;

  console.log('Running all detection scanners...\n');

  for (const scriptName of cmd.scripts) {
    try {
      execFileSync('bash', [path.join(SCRIPTS_DIR, scriptName), ...commandArgs], {
        stdio: 'inherit',
      });
    } catch (e) {
      const exitCode = e.status || 1;
      if (exitCode > worstExit) {
        worstExit = exitCode;
      }
    }
    console.log(''); // blank line between scanners
  }

  process.exit(worstExit);
} else if (COMMANDS[command]) {
  runScript(COMMANDS[command].script, commandArgs);
} else {
  console.error(`Unknown command: ${command}\n`);
  printUsage();
  process.exit(1);
}
