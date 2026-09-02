/**
 * Greenbone / OpenVAS (GVM) adapter — OMP XML parsing + fetch shim
 * Used by lab/docker-compose.lab.yml service `gvm` (greenbone/openvas-scanner:23)
 * Global constraints: no hard dep on GVM; Windows-native still works without Docker.
 */
import { XMLParser } from "fast-xml-parser";

export interface GreenboneFinding {
  cve: string;
  cvss: number;
  description: string;
  severity?: number;
  nvtOid?: string;
  name?: string;
}

// Fast XML parser — keep CVE as string, attributes prefixed
const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  trimValues: true,
  parseAttributeValue: false,
  parseTagValue: false,
  allowBooleanAttributes: true,
});

function toCvss(v: any): number {
  if (v == null || v === "") return 0;
  const n = parseFloat(String(v).trim());
  return Number.isNaN(n) ? 0 : n;
}

function extractDescription(result: any, nvt: any): string {
  // Try result.description, result.name, nvt.name, nvt.description, nvt.tag
  const candidates = [
    result?.description,
    result?.name,
    result?.host,
    nvt?.name,
    nvt?.description,
    nvt?.summary,
    result?.threat,
  ];
  for (const c of candidates) {
    if (c != null && String(c).trim() !== "") {
      // If object with #text (fast-xml-parser with text node), extract
      if (typeof c === "object" && "#text" in c) return String((c as any)["#text"]).trim();
      return String(c).trim();
    }
  }
  return "";
}

function extractCvss(result: any, nvt: any): number {
  const candidates = [
    nvt?.cvss_base,
    nvt?.cvss,
    nvt?.severity,
    result?.severity,
    result?.cvss,
    nvt?.["cvss_base"],
    result?.["cvss"],
  ];
  for (const c of candidates) {
    if (c != null && String(c).trim() !== "") {
      if (typeof c === "object" && "#text" in c) return toCvss((c as any)["#text"]);
      const n = toCvss(c);
      if (n > 0) return n;
    }
  }
  return 0;
}

function extractCveValue(raw: any): string[] {
  if (raw == null) return [];
  let s = "";
  if (typeof raw === "string") s = raw;
  else if (typeof raw === "object" && "#text" in raw) s = String((raw as any)["#text"]);
  else s = String(raw);
  s = s.trim();
  if (!s) return [];
  // CVE field may be "CVE-2023-44487" or "CVE-2023-44487, CVE-2024-3094" or "NOCVE"
  if (s.toUpperCase() === "NOCVE" || s.toUpperCase() === "N/A") return [];
  // Split by comma / space
  const parts = s.split(/[,;\s]+/).map((p) => p.trim()).filter(Boolean);
  const cves = parts.filter((p) => /^CVE-\d{4}-\d{4,}$/i.test(p)).map((p) => p.toUpperCase());
  // If no CVE pattern but original was single CVE-like, keep it
  if (cves.length === 0 && /^CVE-/i.test(s)) return [s.toUpperCase()];
  return cves.length ? cves : [];
}

/**
 * Parse Greenbone OMP / GMP XML report into findings.
 * Supports:
 *   <report><result><nvt><cve>CVE-2023-44487</cve><cvss_base>7.5</cvss_base></nvt></result></report>
 *   <get_results_response><result><nvt oid="..."><cve>CVE-...</cve></nvt><severity>7.5</severity></result></get_results_response>
 *   and nested <results><result>...
 */
export async function parseGreenboneXml(xml: string): Promise<GreenboneFinding[]> {
  if (!xml || typeof xml !== "string" || xml.trim() === "") return [];
  // Quick CVE regex fallback will be used if parser yields nothing
  let parsed: any = null;
  try {
    parsed = parser.parse(xml);
  } catch {
    // fallback to regex-only CVE extraction
    parsed = null;
  }

  const results: any[] = [];

  function collect(node: any) {
    if (node == null) return;
    if (Array.isArray(node)) {
      for (const el of node) collect(el);
      return;
    }
    if (typeof node !== "object") return;
    // If node has 'result' key, collect it
    if (node.result !== undefined) {
      const r = node.result;
      if (Array.isArray(r)) results.push(...r);
      else if (r != null && typeof r === "object") results.push(r);
      // Continue diving into other keys except 'result' to avoid double
      for (const k of Object.keys(node)) {
        if (k === "result") continue;
        collect(node[k]);
      }
      return;
    }
    // Also handle 'results' wrapper
    if (node.results !== undefined) {
      collect(node.results);
      // also dive other keys
      for (const k of Object.keys(node)) {
        if (k === "results") continue;
        collect(node[k]);
      }
      return;
    }
    // Recurse all values
    for (const v of Object.values(node)) {
      collect(v);
    }
  }

  if (parsed) collect(parsed);

  const findings: GreenboneFinding[] = [];
  for (const r of results) {
    const nvt = r.nvt || r.NVT || {};
    // CVE may be in nvt.cve, nvt.refs.ref, r.cve, or directly in tags
    let cveCandidates: any[] = [];
    if (nvt.cve != null) cveCandidates.push(nvt.cve);
    if (r.cve != null) cveCandidates.push(r.cve);
    if (nvt.refs?.ref != null) cveCandidates.push(nvt.refs.ref);
    // nvt may have cve as attribute? handle
    if (nvt["cve"] != null) {
      // already handled
    }
    // Also check nvt itself may be string? not
    let cves: string[] = [];
    for (const cand of cveCandidates) {
      // cand may be array of ref objects
      if (Array.isArray(cand)) {
        for (const el of cand) {
          if (typeof el === "string") cves.push(...extractCveValue(el));
          else if (el?.["#text"]) cves.push(...extractCveValue(el["#text"]));
          else if (el?.cve) cves.push(...extractCveValue(el.cve));
          else if (el?.id && /^CVE-/i.test(String(el.id))) cves.push(String(el.id).toUpperCase());
        }
      } else if (typeof cand === "object" && cand != null) {
        // e.g., { "#text": "CVE-...", "@_id": "CVE-..." }
        if (cand["#text"]) cves.push(...extractCveValue(cand["#text"]));
        else if (cand["@_id"]) cves.push(...extractCveValue(cand["@_id"]));
        else cves.push(...extractCveValue(String(cand)));
      } else {
        cves.push(...extractCveValue(cand));
      }
    }
    // Deduplicate cves per result
    cves = [...new Set(cves)];
    if (cves.length === 0) continue;
    const cvss = extractCvss(r, nvt);
    const description = extractDescription(r, nvt);
    const oid = nvt["@_oid"] || nvt.oid || undefined;
    const name = typeof nvt.name === "string" ? nvt.name : (typeof nvt.name?.["#text"] === "string" ? nvt.name["#text"] : undefined) || r.name || undefined;
    for (const cve of cves) {
      findings.push({
        cve,
        cvss: cvss || 0,
        description: description || name || cve,
        severity: cvss || 0,
        nvtOid: oid,
        name: name,
      });
    }
  }

  // Regex fallback if parser found nothing but XML contains CVE pattern
  if (findings.length === 0 && /CVE-\d{4}-\d{4,}/i.test(xml)) {
    const re = /CVE-\d{4}-\d{4,}/gi;
    const seen = new Set<string>();
    let m: RegExpExecArray | null;
    while ((m = re.exec(xml))) {
      const cve = m[0].toUpperCase();
      if (!seen.has(cve)) {
        seen.add(cve);
        // try to extract cvss near this CVE in XML window
        const windowStart = Math.max(0, m.index - 500);
        const windowEnd = Math.min(xml.length, m.index + 500);
        const window = xml.slice(windowStart, windowEnd);
        const cvssMatch = window.match(/<cvss[^>]*>([^<]+)<\/cvss[^>]*>|<severity[^>]*>([^<]+)<\/severity>/i);
        const cvssStr = cvssMatch ? (cvssMatch[1] || cvssMatch[2] || "0") : "0";
        findings.push({ cve, cvss: toCvss(cvssStr), description: cve, severity: toCvss(cvssStr) });
      }
    }
  }

  return findings;
}

/**
 * Fetch findings from a live GVM / Greenbone scanner via OMP/GMP.
 * Lab shim: GET http(s)://host:port/omp or GMP XML report.
 * Returns TrivyItem-compatible shape for inventory ingestor.
 * If GVM is unreachable (lab off), returns [] gracefully.
 */
export async function fetchGreenboneFindings(opts: {
  host: string;
  port: number;
  username?: string;
  password?: string;
  timeoutMs?: number;
  useTls?: boolean;
}): Promise<GreenboneFinding[]> {
  const scheme = opts.useTls ? "https" : "http";
  const base = `${scheme}://${opts.host}:${opts.port}`;
  const candidates = [
    `${base}/omp`, // OMP endpoint
    `${base}/gmp`, // GMP (newer)
    `${base}/report`, // generic
    `${base}/`, // fallback
  ];

  const headers: Record<string, string> = {
    Accept: "application/xml, text/xml, */*",
  };
  if (opts.username && opts.password) {
    const auth = Buffer.from(`${opts.username}:${opts.password}`).toString("base64");
    headers.Authorization = `Basic ${auth}`;
  }

  const timeoutMs = opts.timeoutMs ?? 5000;
  for (const url of candidates) {
    try {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), timeoutMs);
      const res = await fetch(url, {
        method: "GET",
        headers,
        signal: controller.signal,
      } as any);
      clearTimeout(t);
      if (!res.ok) continue;
      const text = await res.text();
      if (!text || !text.trim()) continue;
      // If response is XML, parse it
      if (text.includes("<") && /cve|report|result/i.test(text)) {
        const parsed = await parseGreenboneXml(text);
        if (parsed.length > 0) return parsed;
        // If XML but no findings, still return empty (no need to try next url)
        if (text.includes("<report") || text.includes("<result")) return parsed;
      }
      // If JSON (some GVM wrappers return JSON), try JSON CVE extraction
      if (text.trim().startsWith("{") || text.trim().startsWith("[")) {
        try {
          const j = JSON.parse(text);
          const str = JSON.stringify(j);
          const re = /CVE-\d{4}-\d{4,}/gi;
          const cves = [...new Set((str.match(re) || []).map((c) => c.toUpperCase()))];
          if (cves.length) return cves.map((cve) => ({ cve, cvss: 0, description: cve }));
        } catch {}
      }
    } catch {
      // try next candidate
      continue;
    }
  }
  return [];
}

/**
 * Alias for compatibility with older naming
 */
export const getGreenboneFindings = fetchGreenboneFindings;
export const fetchGvmFindings = fetchGreenboneFindings;
