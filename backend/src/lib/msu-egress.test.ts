import { describe, it, expect } from 'vitest';
import { isAllowedMsuUrl, buildDispatcher } from './msu-egress.js';

describe('isAllowedMsuUrl', () => {
  it('allows Microsoft CDN hosts', () => {
    expect(isAllowedMsuUrl('https://download.windowsupdate.com/d/msdownload/update/software/secu/2024/01/windows11.0-kb5034123-x64_abc.msu')).toBe(true);
    expect(isAllowedMsuUrl('https://catalog.update.microsoft.com/DownloadDialog.aspx')).toBe(true);
    expect(isAllowedMsuUrl('https://msdl.microsoft.com/download/symbols/x.msu')).toBe(true);
  });
  it('rejects anything else, including lookalike hosts and non-https', () => {
    expect(isAllowedMsuUrl('https://evil.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('https://download.windowsupdate.com.evil.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('http://download.windowsupdate.com/x.msu')).toBe(false);
    expect(isAllowedMsuUrl('not a url')).toBe(false);
  });
});

describe('buildDispatcher', () => {
  it('returns undefined without proxy env (direct egress)', () => {
    delete process.env.HTTPS_PROXY; delete process.env.HTTP_PROXY;
    delete process.env.https_proxy; delete process.env.http_proxy;
    expect(buildDispatcher()).toBeUndefined();
  });
  it('returns a dispatcher when proxy env is set', () => {
    process.env.HTTPS_PROXY = 'http://proxy.local:8080';
    expect(buildDispatcher()).toBeDefined();
    delete process.env.HTTPS_PROXY;
  });
});
