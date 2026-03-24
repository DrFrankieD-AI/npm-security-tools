#!/usr/bin/env node
'use strict';
const { execFileSync } = require('child_process');
const path = require('path');
const script = path.join(__dirname, '..', 'detect-shai-hulud.sh');
try {
  execFileSync('bash', [script, ...process.argv.slice(2)], { stdio: 'inherit' });
} catch (e) {
  process.exit(e.status || 1);
}
