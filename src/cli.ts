#!/usr/bin/env node
import { toBase64Url } from './base64.js';

const cmd = process.argv[2];

function generateKey(): void {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const b64url = toBase64Url(bytes);
  process.stdout.write(b64url + '\n');
}

function help(): void {
  const text = `knot — per-tenant encryption

USAGE
  npx knot <command>

COMMANDS
  generate-key      Print a fresh 32-byte master key (base64url)
  help              Show this help

EXAMPLES
  # Generate a master key for your .env
  npx knot generate-key > .env.master
`;
  process.stdout.write(text);
}

switch (cmd) {
  case 'generate-key':
  case 'gen':
    generateKey();
    break;
  case 'help':
  case '--help':
  case '-h':
  case undefined:
    help();
    break;
  default:
    process.stderr.write(`Unknown command: ${cmd}\nRun: npx knot help\n`);
    process.exit(1);
}
