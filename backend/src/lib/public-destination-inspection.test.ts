// A guard that could not RUN must not report a verdict it never determined.
//
// `isPrivateTarget` used to catch every throw and answer `true`, so a DNS timeout became "url
// resolves to a private/loopback/link-local target" - a confident security verdict about a check
// that never ran, and wrong in the direction that costs most: a transient resolver fault tells an
// operator their host is on a private network when the truth is that the lookup did not complete.
//
// The class of defect is the campaign's dominant one - a verdict derived from something that did not
// happen - and the reason it survived is that the old boolean signature had no way to express
// "undetermined". `PublicDestinationError` already carried the distinction in its `code`, so the fix
// was to surface it rather than to invent a third answer.

import { describe, it, expect, vi } from 'vitest';
import {
  __setPinnedTransportForTests,
  isPrivateTarget,
  inspectPublicTarget,
  PublicDestinationError,
  requestPinnedPublicUrlStream,
  type ConnectFn,
  type Resolver,
} from './public-destination.js';

// The resolver contract is `(hostname, {all}) => Promise<DnsAnswer[]>` - a bare ARRAY of answers,
// each `{address, family}`. The first draft of these fixtures answered `{addrs: [...]}`, which the
// module read as "resolved to nothing", so BOTH the loopback and the public fixture were silently
// exercising the empty-answer path. Two of the four cases passed for the wrong reason; that is the
// cost of writing a fixture before reading the type it has to satisfy.
type ResolverLike = Resolver;
const asResolver = (fn: () => Promise<Array<{ address: string; family: 4 | 6 }>>): ResolverLike =>
  fn as unknown as ResolverLike;

// A resolver that always fails the way a real one does under load: the lookup never completes.
const deadResolver = asResolver(async () => {
  throw new Error('getaddrinfo ENOTFOUND resolver.internal');
});
// A resolver that answers, and answers "this is a loopback address" - a check that RAN.
const loopbackResolver = asResolver(async () => [{ address: '127.0.0.1', family: 4 as const }]);
// A resolver that answers, and answers "this is a normal public address".
const publicResolver = asResolver(async () => [{ address: '93.184.216.34', family: 4 as const }]);

describe('public-destination: an undetermined target is not a private target', () => {
  it('a resolver failure is reported as UNDETERMINED, never as private', async () => {
    const got = await inspectPublicTarget('https://example.com/hook', { resolver: deadResolver });

    // THE CLAIM. `private` must be false, because nothing proved the target private.
    expect(got.private, 'a DNS failure was reported as a private target - a verdict about a check that never ran').toBe(false);
    // And the caller must still be able to say WHAT happened, which a bare boolean could not.
    expect(got.error, 'the typed error must reach the caller so it can report "could not verify"').toBeDefined();
    expect(got.error!.code).toBe('SSRF_RESOLVE_FAILED');
    // The code is what distinguishes this from a refusal, and the STATUS is deliberately not
    // asserted here: `resolvePublicDestination` converts a resolver throw to SSRF_RESOLVE_FAILED at
    // 400, while an UNTYPED throw is wrapped at 502 below. The status is a separate question from
    // the verdict this file is about, and asserting a value the resolver path does not produce
    // would be asserting a wish.

    // The boolean form agrees, and says the same narrower thing.
    expect(await isPrivateTarget('https://example.com/hook', { resolver: deadResolver })).toBe(false);
  });

  it('a check that RAN and found a loopback address IS reported as private', async () => {
    // THE POSITIVE CONTROL, and it is not decoration. Without it, the case above would also pass
    // if `private` were simply always false - which would disable the guard entirely and read as
    // a fix. A guard that can no longer say "private" is not a more honest guard, it is no guard.
    const got = await inspectPublicTarget('https://internal.example/hook', { resolver: loopbackResolver });
    expect(got.private, 'a loopback target must still be refused as private').toBe(true);
    expect(got.error!.code).toBe('SSRF_TARGET_NOT_PUBLIC');
    expect(got.error!.status).toBe(400);

    expect(await isPrivateTarget('https://internal.example/hook', { resolver: loopbackResolver })).toBe(true);
  });

  it('a genuinely public target is not private', async () => {
    const got = await inspectPublicTarget('https://example.com/hook', { resolver: publicResolver });
    expect(got.private).toBe(false);
    // No error at all: a passing guard returns a verdict of "public" and nothing to report.
    expect(got.error).toBeUndefined();
  });

  it('a resolver returning NOTHING is undetermined, not private', async () => {
    // A distinct shape from a throwing resolver, and one a real empty DNS answer produces. The
    // old `catch` could not tell this from a private target either.
    const emptyResolver = asResolver(async () => []);
    const got = await inspectPublicTarget('https://example.com/hook', { resolver: emptyResolver });
    expect(got.private, 'an empty resolver answer was reported as a private target').toBe(false);
    expect(got.error!.code).toBe('SSRF_RESOLVE_FAILED');
  });

  it('an UNTYPED throw is also undetermined, not private', async () => {
    // The old `catch` accepted anything. A transport that throws something that is not a
    // PublicDestinationError must land in the same "could not determine" bucket rather than being
    // reported as a security verdict.
    const brokenResolver = async (): Promise<never> => {
      // eslint-disable-next-line @typescript-eslint/no-throw-literal
      throw 'a bare string, not an Error';
    };
    const got = await inspectPublicTarget('https://example.com/hook', { resolver: brokenResolver as ResolverLike });
    expect(got.private, 'an untyped throw was reported as a private target').toBe(false);
    expect(got.error).toBeInstanceOf(PublicDestinationError);
  });

  it('a malformed URL is the CALLER fault, and stays 400', async () => {
    // The one case that must still read as a refusal attributable to the caller: the guard ran,
    // and the input is unusable regardless of any network.
    const got = await inspectPublicTarget('not a url at all', { resolver: publicResolver });
    expect(got.private).toBe(true);
    expect(got.error!.code).toBe('SSRF_URL_INVALID');
    expect(got.error!.status).toBe(400);
  });
});

describe('public-destination: an inspection verdict is not a reusable dial authorization', () => {
  it('the streaming request resolves again and refuses a host that rebound after inspection', async () => {
    const resolver = vi
      .fn<Resolver>()
      .mockResolvedValueOnce([{ address: '93.184.216.34', family: 4 }])
      .mockResolvedValueOnce([{ address: '127.0.0.1', family: 4 }])
      .mockResolvedValue([{ address: '93.184.216.34', family: 4 }]);
    const connect = vi.fn<ConnectFn>(async (destination) => ({
      peerAddress: destination.address,
      response: new Response('ok', { status: 200 }),
    }));
    __setPinnedTransportForTests({ resolver, connect });

    try {
      const url = 'https://example.com/stream';
      expect((await inspectPublicTarget(url, { resolver })).private).toBe(false);
      await expect(requestPinnedPublicUrlStream(url)).rejects.toMatchObject({ code: 'SSRF_TARGET_NOT_PUBLIC' });
      expect(connect).not.toHaveBeenCalled();

      // POSITIVE CONTROL: the same streaming path really delivers when the call-time answer is
      // public. Without it, "the rebound host never connected" could mean no request ever ran.
      const response = await requestPinnedPublicUrlStream(url);
      expect(await response.text()).toBe('ok');
      expect(connect).toHaveBeenCalledTimes(1);
      expect(connect.mock.calls[0]![0].address).toBe('93.184.216.34');
    } finally {
      __setPinnedTransportForTests(null);
    }
  });
});
