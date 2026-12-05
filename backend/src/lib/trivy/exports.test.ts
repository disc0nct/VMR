import { describe, expect, it } from 'vitest';
import * as worker from '../../worker/trivy-release.js';
import * as contracts from './contracts.js';
import * as childProcess from './child-process.js';
import * as backoff from './backoff.js';
import * as version from './version.js';
import * as metadata from './metadata.js';
import * as archive from './archive.js';
import * as fetch from './fetch.js';
import * as checksum from './checksum.js';
import * as signature from './signature.js';
import * as signatureFetch from './signature-fetch.js';

/** The worker path is a compatibility API, not a second implementation. */
describe('Trivy worker compatibility re-exports', () => {
  it('re-exports the exact extracted values by identity', () => {
    const pairs: Array<[unknown, unknown, string]> = [
      [worker.TRIVY_MAX_ASSET_BYTES, contracts.TRIVY_MAX_ASSET_BYTES, 'TRIVY_MAX_ASSET_BYTES'],
      [worker.TRIVY_MAX_MANIFEST_BYTES, contracts.TRIVY_MAX_MANIFEST_BYTES, 'TRIVY_MAX_MANIFEST_BYTES'],
      [worker.TRIVY_MAX_BUNDLE_BYTES, contracts.TRIVY_MAX_BUNDLE_BYTES, 'TRIVY_MAX_BUNDLE_BYTES'],
      [worker.CHILD_MAX_BUFFER, childProcess.CHILD_MAX_BUFFER, 'CHILD_MAX_BUFFER'],
      [worker.runChecked, childProcess.runChecked, 'runChecked'],
      [worker.BACKOFF_BASE_MS, backoff.BACKOFF_BASE_MS, 'BACKOFF_BASE_MS'],
      [worker.BACKOFF_MAX_MS, backoff.BACKOFF_MAX_MS, 'BACKOFF_MAX_MS'],
      [worker.trivyShouldAttempt, backoff.trivyShouldAttempt, 'trivyShouldAttempt'],
      [worker.trivyNoteFailure, backoff.trivyNoteFailure, 'trivyNoteFailure'],
      [worker.trivyNoteSuccess, backoff.trivyNoteSuccess, 'trivyNoteSuccess'],
      [worker.compareSemver, version.compareSemver, 'compareSemver'],
      [worker.stagedVersion, metadata.stagedVersion, 'stagedVersion'],
      [worker.trivyMirrorWritesCollide, archive.trivyMirrorWritesCollide, 'trivyMirrorWritesCollide'],
      [worker.extractZip, archive.extractZip, 'extractZip'],
      [worker.extractTarball, archive.extractTarball, 'extractTarball'],
      [worker.readBoundedText, fetch.readBoundedText, 'readBoundedText'],
      [worker.TRIVY_ASSET_HOSTS, fetch.TRIVY_ASSET_HOSTS, 'TRIVY_ASSET_HOSTS'],
      [worker.parseChecksumManifest, checksum.parseChecksumManifest, 'parseChecksumManifest'],
      [worker.TRIVY_SIGNATURE_STATES, signature.TRIVY_SIGNATURE_STATES, 'TRIVY_SIGNATURE_STATES'],
      [worker.MIN_SIGNATURE_IDENTITY_LENGTH, signature.MIN_SIGNATURE_IDENTITY_LENGTH, 'MIN_SIGNATURE_IDENTITY_LENGTH'],
      [worker.signatureStatePermitsInstall, signature.signatureStatePermitsInstall, 'signatureStatePermitsInstall'],
      [worker.resolveSignatureTrust, signature.resolveSignatureTrust, 'resolveSignatureTrust'],
      [worker.dssePreAuthEncoding, signature.dssePreAuthEncoding, 'dssePreAuthEncoding'],
      [worker.certificateIdentityUris, signature.certificateIdentityUris, 'certificateIdentityUris'],
      [worker.decideSignature, signature.decideSignature, 'decideSignature'],
      [worker.verifyReleaseAssetSignature, signatureFetch.verifyReleaseAssetSignature, 'verifyReleaseAssetSignature'],
    ];
    for (const [actual, expected, name] of pairs) {
      expect(actual, `${name} must exist on the worker compatibility path`).toBeDefined();
      expect(actual, `${name} must be the extracted implementation itself`).toBe(expected);
    }
  });
});
