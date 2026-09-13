import { describe, it, expect } from 'vitest';
import { isAllowedMsuUrl, isDirectMsuFileUrl, buildDispatcher } from './msu-egress.js';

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

describe('isDirectMsuFileUrl', () => {
  it('accepts direct .msu file links on the CDN (query strings ignored)', () => {
    expect(isDirectMsuFileUrl('https://download.windowsupdate.com/d/msdownload/update/software/secu/2024/01/windows11.0-kb5034123-x64_abc.msu')).toBe(true);
    expect(isDirectMsuFileUrl('https://msdl.microsoft.com/download/symbols/x.MSU')).toBe(true);
    expect(isDirectMsuFileUrl('https://download.microsoft.com/download/x/y.msu?dl=1')).toBe(true);
  });
  it('rejects catalog search/dialog pages: MSRC links are not files', () => {
    // 113/113 sampled MSRC downloadUrls are Search.aspx links — feeding one
    // to the downloader would fetch HTML, so the gate must refuse them.
    expect(isDirectMsuFileUrl('https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5052006')).toBe(false);
    expect(isDirectMsuFileUrl('https://catalog.update.microsoft.com/DownloadDialog.aspx')).toBe(false);
    expect(isDirectMsuFileUrl('https://evil.com/x.msu')).toBe(false);
    expect(isDirectMsuFileUrl('http://download.windowsupdate.com/x.msu')).toBe(false);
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
