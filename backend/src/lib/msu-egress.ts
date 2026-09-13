import { ProxyAgent } from 'undici';

export const MS_CDN_HOSTS = [
  'catalog.update.microsoft.com',
  'catalog.s.download.windowsupdate.com',
  'download.windowsupdate.com',
  'msdl.microsoft.com',
  'download.microsoft.com',
  'tlu.dl.delivery.mp.microsoft.com',
] as const;

export function isAllowedMsuUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return false;
    return (MS_CDN_HOSTS as readonly string[]).includes(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// Node's global fetch does NOT honor *PROXY env vars — without this,
// proxied sites silently bypass the proxy. Undici ProxyAgent reads nothing
// automatically either: we pass the env value explicitly.
export function buildDispatcher(): import('undici').Dispatcher | undefined {
  const proxy =
    process.env.HTTPS_PROXY || process.env.HTTP_PROXY ||
    process.env.https_proxy || process.env.http_proxy;
  if (!proxy) return undefined;
  return new ProxyAgent(proxy);
}

// Best-effort only: the Update Catalog search page is JS-driven and
// rate-limited. Short timeout, static HTML regex for a direct .msu href on
// an allowlisted host, else null (caller degrades to manual upload).
export async function scrapeCatalogCdnUrl(kb: string): Promise<string | null> {
  const digits = String(kb).replace(/^kb/i, '').replace(/\D/g, '');
  if (!digits) return null;
  const res = await fetch(
    `https://www.catalog.update.microsoft.com/Search.aspx?q=KB${digits}`,
    {
      headers: { 'User-Agent': 'VMR-intel/0.1' },
      signal: AbortSignal.timeout(15000),
      dispatcher: buildDispatcher(),
    } as any
  );
  if (!res.ok) return null;
  const html = await res.text();
  const m = html.match(/https:\/\/[a-z0-9./_-]*windowsupdate\.com\/[a-zA-Z0-9./_?=&%-]*?\.msu/i)
    || html.match(/https:\/\/(?:msdl\.microsoft\.com|download\.microsoft\.com)\/[a-zA-Z0-9./_?=&%-]*?\.msu/i);
  const url = m?.[0] ?? null;
  return url && isAllowedMsuUrl(url) ? url : null;
}
