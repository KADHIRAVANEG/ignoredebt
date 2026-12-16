#!/usr/bin/env node

const { spawn } = require('node:child_process');

const python = process.env.IGNOREDEBT_PYTHON || 'python3';
const child = spawn(python, ['-m', 'ignoredebt', ...process.argv.slice(2)], {
  stdio: 'inherit',
  env: process.env,
  shell: false,
});

child.on('error', (error) => {
  console.error(`Could not start Python (${python}): ${error.message}`);
  console.error('Install the Python package first; see npm/README.md.');
  process.exitCode = 2;
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exitCode = code ?? 2;
});
