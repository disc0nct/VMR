/**
 * Round-6 heal: evidence rows mis-flagged by the storeEvidence ordering bug.
 * Any locally-persisted diff.json that says verified:false but whose postJson
 * declares verified:true AND carries a real signature (server- or agent-
 * attested) is re-stamped verified:true. Idempotent; dry-run by default,
 * --apply to write.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const apply = process.argv.includes('--apply');
const here = typeof __dirname !== 'undefined' ? __dirname : path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../data/evidence');
let scanned = 0, healed = 0;

function walk(dir: string) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { walk(p); continue; }
    if (!/diff\.json$/.test(e.name)) continue;
    scanned++;
    try {
      const rec = JSON.parse(fs.readFileSync(p, 'utf8'));
      const sig = typeof rec.attestationSig === 'string' && (rec.attestationSig.startsWith('ed25519:') || rec.attestationSig.startsWith('agent:'));
      if (rec.verified === false && rec.postJson?.verified === true && sig) {
        if (apply) { rec.verified = true; fs.writeFileSync(p, JSON.stringify(rec, null, 2), 'utf8'); }
        healed++;
      }
    } catch { /* unreadable rows are left alone */ }
  }
}

if (!fs.existsSync(ROOT)) { console.log('no evidence dir at', ROOT); process.exit(0); }
walk(ROOT);
console.log(`${apply ? 'HEALED' : 'DRY'}: scanned=${scanned} misflagged=${healed}`);
