/**
 * DEPRECATED - a no-op by design, kept so an operator who still runs it gets a
 * clear answer instead of silently re-introducing I3.
 *
 * This used to re-stamp any diff.json that said verified:false but whose
 * postJson declared verified:true AND carried a signature the script accepted as
 * "server- or agent-attested". That check was the bug, not the healing: an
 * `ed25519:` string was accepted without ever being verified, and the server's
 * OWN signature over the hash pair satisfied it. Running it therefore upgraded
 * unbacked rows to verified:true - the exact pattern I3 removes, and the reason
 * `storeEvidence` no longer lets a server signature mark a row verified.
 *
 * A verified row now requires a real device-signed result proof, which this
 * script cannot evaluate: it would have to re-verify signatures against enrolled
 * DeviceResultKeys. Re-verify through the API instead
 * (GET /api/v1/reports/evidence/:deviceId/:findingId/diff reports verifiedReason
 * and resultKeyFingerprint for every row).
 *
 * This script writes NOTHING, with or without --apply. --apply is accepted and
 * reported as refused, so an existing runbook entry fails loudly rather than
 * quietly healing rows the way it used to.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = typeof __dirname !== 'undefined' ? __dirname : path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '../data/evidence');

console.log('heal-evidence-verified is DEPRECATED and made no changes.');
console.log(`It would have scanned ${ROOT}, but a "verified" row now requires a real device-signed`);
console.log('result proof, which this script cannot verify. Re-verify through the API:');
console.log('  GET /api/v1/reports/evidence/:deviceId/:findingId/diff');
console.log('  -> evidence.verified, evidence.verifiedReason, evidence.resultKeyFingerprint');
if (process.argv.includes('--apply')) {
  console.log('--apply refused: this script used to upgrade unbacked rows to verified:true, which is the defect.');
}
process.exit(0);
