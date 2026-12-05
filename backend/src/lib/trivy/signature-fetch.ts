import fs from 'node:fs';
import { artifactSize } from './archive.js';
import { fetchPinned, readBoundedText, type TrivyFetchTarget } from './fetch.js';
import { decideSignature, type TrivySignatureTrust, type TrivySignatureVerdict } from './signature.js';

export interface TrivySignatureIo extends TrivyFetchTarget {
  maxAssetBytes: number;
  maxBundleBytes: number;
}

/**
 * Fetch and decide for ONE asset. With the gate off this performs no request and
 * reads no file. The staged asset is re-read only when a hashedrekord signature
 * requires its bytes; nothing is downloaded twice.
 */
export async function verifyReleaseAssetSignature(
  e: TrivySignatureIo,
  trust: TrivySignatureTrust,
  base: string,
  asset: string,
  expectedSha256: string,
  assetPath: string,
): Promise<TrivySignatureVerdict> {
  const ask = (extra: Record<string, unknown>): TrivySignatureVerdict =>
    decideSignature({ trust, body: null, expectedSha256, expectedAssetName: asset, ...extra } as Parameters<typeof decideSignature>[0]);
  if (!trust.enabled) return ask({});
  const name = `${asset}.sigstore.json`;
  const got = await fetchPinned(e, `${base}/${name}`, name);
  if (!got.ok) return ask({ fetchFailure: got.error });
  // A body that does not exist and a body that could not be fetched are different failures.
  if (!got.res.ok) return ask({ originStatus: got.res.status });
  if (!got.res.body) return ask({ fetchFailure: `${name} came back with no body` });
  const read = await readBoundedText(got.res, name, e.maxBundleBytes);
  if (!read.ok) return ask({ fetchFailure: read.error });

  let assetBytes: Buffer;
  try {
    const size = artifactSize(assetPath);
    if (size === null || size === 0) return ask({ fetchFailure: `the staged ${asset} is missing or empty, so its signature cannot be checked` });
    if (size > e.maxAssetBytes) return ask({ fetchFailure: `the staged ${asset} is ${size} bytes, over the ${e.maxAssetBytes} byte cap` });
    assetBytes = fs.readFileSync(assetPath);
  } catch (err: any) {
    return ask({ fetchFailure: `the staged ${asset} could not be re-read for signature verification: ${String(err?.message || err).slice(0, 100)}` });
  }
  return decideSignature({ trust, body: read.text, expectedSha256, expectedAssetName: asset, assetBytes });
}
