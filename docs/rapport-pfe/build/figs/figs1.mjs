import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";

const OUT = resolve("docs/rapport-pfe/build/figs/out");
mkdirSync(OUT, { recursive: true });

// Design width: 1000 CSS px. Inserted at 16 cm this yields ~7.2 pt body text,
// which is the same optical size as the surrounding figure captions.
const CSS = `
:root{
  --ink:#0F172A; --body:#1E293B; --muted:#64748B; --line:#CBD5E1;
  --teal:#0F766E; --teal2:#14B8A6; --tealsoft:#E6F4F1;
  --amber:#B45309; --ambersoft:#FEF3C7;
  --red:#B91C1C; --redsoft:#FEE2E2;
  --slate50:#F8FAFC; --slate100:#F1F5F9; --slate200:#E2E8F0;
  --violet:#5B21B6; --violetsoft:#EDE9FE;
}
*{box-sizing:border-box;}
html,body{margin:0;padding:0;background:#fff;}
body{font-family:"Segoe UI","Inter",system-ui,-apple-system,sans-serif;color:var(--body);
     -webkit-font-smoothing:antialiased;}
.canvas{width:1000px;padding:26px 26px 30px;background:#fff;}
.layer{border:1px solid var(--line);border-radius:10px;padding:10px 12px 12px;background:#fff;}
.layer.tint{background:var(--slate50);}
.lbl{font-size:12px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--teal);margin-bottom:8px;}
.lbl .n{display:inline-block;min-width:17px;height:17px;line-height:17px;text-align:center;border-radius:4px;
        background:var(--teal);color:#fff;font-size:11px;margin-right:6px;letter-spacing:0;}
.chips{display:flex;flex-wrap:wrap;gap:6px;}
.chip{border:1px solid var(--line);border-radius:6px;padding:5px 8px;font-size:13px;background:#fff;color:var(--body);white-space:nowrap;}
.chip.t{background:var(--tealsoft);border-color:#B7DDD6;color:#0B4F49;}
.chip.a{background:var(--ambersoft);border-color:#F3D08A;color:#7C3E06;}
.chip.r{background:var(--redsoft);border-color:#F3B4B4;color:#8A1616;}
.chip.v{background:var(--violetsoft);border-color:#CFC2F5;color:#4C1D95;}
.chip.s{background:var(--slate100);border-color:var(--slate200);color:#334155;}
.conn{display:flex;flex-direction:column;align-items:center;height:22px;justify-content:center;}
.conn .ln{width:1.5px;height:12px;background:var(--line);}
.conn .ar{width:0;height:0;border-left:5px solid transparent;border-right:5px solid transparent;border-top:6px solid var(--line);}
.row{display:flex;gap:12px;align-items:stretch;}
.col{display:flex;flex-direction:column;gap:0;}
.grow{flex:1;}
.card{border:1px solid var(--line);border-radius:10px;padding:11px 12px;background:#fff;}
.card h4{margin:0 0 6px;font-size:14px;color:var(--ink);font-weight:700;}
.card p{margin:0;font-size:12.5px;color:var(--muted);line-height:1.45;}
.kpi{font-size:24px;font-weight:700;color:var(--teal);line-height:1;}
.legend{display:flex;gap:14px;font-size:12px;color:var(--muted);align-items:center;flex-wrap:wrap;}
.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:5px;vertical-align:-1px;}
table.flat{width:100%;border-collapse:collapse;font-size:12px;}
table.flat th{text-align:left;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);
  font-weight:700;padding:5px 6px;border-bottom:1px solid var(--line);}
table.flat td{padding:5px 6px;border-bottom:1px solid var(--slate200);}
table.flat tr:last-child td{border-bottom:none;}
.mono{font-family:"Cascadia Mono","Consolas",monospace;}
`;

const pages = {};

// ---------------------------------------------------------------- 1 architecture
pages["arch"] = `
<div class="canvas">
  <div class="row" style="gap:14px">
    <div class="col grow">
      <div class="layer tint" style="padding-bottom:11px">
        <div class="lbl"><span class="n">1</span>Operators</div>
        <div class="chips">
          <span class="chip s">Security Analyst</span><span class="chip s">IT Operator</span>
          <span class="chip s">Auditor</span><span class="chip s">Executive</span>
          <span class="chip">Browser console</span><span class="chip">RBAC-gated navigation</span>
        </div>
      </div>
      <div class="conn"><div class="ln"></div><div class="ar"></div></div>
      <div class="layer">
        <div class="lbl"><span class="n">2</span>Presentation &mdash; Next.js 16 &middot; React 19 &middot; HeroUI v3</div>
        <div class="chips">
          <span class="chip t">Dashboard</span><span class="chip t">Findings</span><span class="chip t">Remediations</span>
          <span class="chip t">Posture</span><span class="chip t">Devices</span><span class="chip t">Scans</span>
          <span class="chip t">Lifecycle</span><span class="chip t">Policies</span><span class="chip t">Users</span>
          <span class="chip t">Audit</span><span class="chip t">Reports</span><span class="chip t">Integrations</span>
          <span class="chip t">Settings</span>
        </div>
      </div>
      <div class="conn"><div class="ln"></div><div class="ar"></div></div>
      <div class="layer">
        <div class="lbl"><span class="n">3</span>API &mdash; Express 4 &middot; TypeScript 5.9 &middot; one entry point</div>
        <div class="chips" style="margin-bottom:8px">
          <span class="chip a">helmet / CSP</span><span class="chip a">CORS allow-list</span><span class="chip a">JWT + TOTP</span>
          <span class="chip a">RBAC</span><span class="chip a">device identity</span><span class="chip a">rate limit</span>
          <span class="chip a">1 MB / 25 MB bodies</span><span class="chip a">flat error funnel</span>
        </div>
        <div class="chips">
          <span class="chip">auth</span><span class="chip">inventory</span><span class="chip">vuln</span><span class="chip">lifecycle</span>
          <span class="chip">remediation</span><span class="chip">policy</span><span class="chip">scan</span><span class="chip">report</span>
          <span class="chip">audit</span><span class="chip">integration</span><span class="chip">intel</span><span class="chip">agent</span>
          <span class="chip">posture</span><span class="chip">users</span><span class="chip">settings</span>
        </div>
      </div>
      <div class="conn"><div class="ln"></div><div class="ar"></div></div>
      <div class="layer tint">
        <div class="lbl"><span class="n">4</span>Workers &mdash; self-scheduled, leased, restart-safe</div>
        <div class="chips">
          <span class="chip v">slaChecker</span><span class="chip v">ingest-queue</span><span class="chip v">auto-dispatch</span>
          <span class="chip v">task-timeouts</span><span class="chip v">scan-scheduler</span><span class="chip v">scan-watchdog</span>
          <span class="chip v">command-bus</span><span class="chip v">epss-refresh</span><span class="chip v">msrc-refresh</span>
          <span class="chip v">posture-sweep</span><span class="chip v">offline-bundle-gc</span><span class="chip v">trivy-release</span>
          <span class="chip v">lifecycle-feed</span><span class="chip v">abandoned-runs-sweep</span>
        </div>
      </div>
      <div class="conn"><div class="ln"></div><div class="ar"></div></div>
      <div class="layer">
        <div class="lbl"><span class="n">5</span>Persistence &mdash; on-premise by construction</div>
        <div class="chips">
          <span class="chip s">SQLite (Windows)</span><span class="chip s">PostgreSQL 16</span>
          <span class="chip s">Redis pub/sub</span><span class="chip s">evidence store</span>
          <span class="chip s">CA + Ed25519 keys</span><span class="chip s">Trivy / MSU / posture mirrors</span>
        </div>
      </div>
      <div class="conn"><div class="ln"></div><div class="ar"></div></div>
      <div class="layer tint">
        <div class="lbl"><span class="n">6</span>Managed fleet &mdash; one static Go binary</div>
        <div class="chips">
          <span class="chip t">Windows 10 / 11 / Server</span><span class="chip a">Windows 7 legacy</span>
          <span class="chip t">Linux deb / rpm</span>
          <span class="chip s">inventory</span><span class="chip s">trivy</span><span class="chip s">osquery</span>
          <span class="chip s">posture</span><span class="chip s">executor + rollback</span>
        </div>
      </div>
    </div>

    <div style="width:232px;display:flex;flex-direction:column;gap:10px">
      <div class="layer" style="border-style:dashed">
        <div class="lbl" style="color:var(--amber)">External</div>
        <div class="chips" style="flex-direction:column">
          <span class="chip a">AWX / Ansible</span>
          <span class="chip a">Greenbone / OpenVAS</span>
          <span class="chip a">OCS Inventory</span>
          <span class="chip a">GLPI</span>
          <span class="chip a">Wazuh / SIEM (CEF)</span>
          <span class="chip a">Grafana</span>
          <span class="chip a">MSRC / EPSS / NVD</span>
          <span class="chip a">SMTP / webhooks</span>
        </div>
      </div>
      <div class="card" style="background:var(--tealsoft);border-color:#B7DDD6">
        <h4>Trust boundary</h4>
        <p>Every arrow that crosses a zone is authenticated: JWT + TOTP for people, pinned X.509
        fingerprint for devices, Ed25519 for commands and offline bundles.</p>
      </div>
      <div class="card">
        <h4>One process</h4>
        <p>API, schedulers and workers share one Prisma client and one audit chain. A separate queue
        service would add a consistency boundary the chain cannot cross.</p>
      </div>
    </div>
  </div>
</div>`;

// ---------------------------------------------------------------- 2 pipeline
const stage = (n, t, d) => `
  <div class="card" style="flex:1;min-height:118px;border-top:3px solid var(--teal);padding:9px 10px">
    <div style="display:flex;gap:6px;align-items:center;margin-bottom:5px">
      <span style="width:19px;height:19px;border-radius:50%;background:var(--teal);color:#fff;font-size:11px;
        font-weight:700;display:flex;align-items:center;justify-content:center;flex:none">${n}</span>
      <h4 style="margin:0;font-size:13.5px">${t}</h4>
    </div>
    <p style="font-size:11.8px;line-height:1.35">${d}</p>
  </div>`;
const hconn = `<div style="display:flex;align-items:center;width:16px;justify-content:center;flex:none">
  <div style="height:1.5px;width:8px;background:var(--line)"></div>
  <div style="width:0;height:0;border-top:4px solid transparent;border-bottom:4px solid transparent;border-left:5px solid var(--line)"></div></div>`;

pages["pipeline"] = `
<div class="canvas">
  <div class="row" style="align-items:stretch">
    ${stage(1, "Discover", "The agent inventories packages, OS build, services and posture, signs the payload and posts it.")}
    ${hconn}
    ${stage(2, "Normalise", "One package-identity derivation turns vendor spellings into name + version + ecosystem.")}
    ${hconn}
    ${stage(3, "Detect", "The bundled Trivy database maps package versions and Windows KBs to CVEs, offline.")}
    ${hconn}
    ${stage(4, "Correlate", "Findings are upserted per device and CVE with evidence pointers and a denormalised index.")}
  </div>
  <div style="display:flex;justify-content:flex-end;padding-right:6px;height:26px">
    <div style="width:1.5px;background:var(--line)"></div>
  </div>
  <div class="row" style="align-items:stretch">
    ${stage(5, "Prioritise", "Risk score, KEV flag and SLA due date come from one module, for every writer.")}
    ${hconn}
    ${stage(6, "Decide", "Analyst triages; two distinct approvers for critical assets and, where policy enables it, for KEV.")}
    ${hconn}
    ${stage(7, "Remediate", "Dispatcher checks window, freeze and rollout ring, signs the command, agent executes.")}
    ${hconn}
    ${stage(8, "Prove", "Pre/post evidence, verification, rollback and a hash-chained audit entry per transition.")}
  </div>
  <div style="margin-top:16px" class="row">
    <div class="card grow" style="background:var(--slate50)">
      <h4>Closed loop</h4>
      <p>A rescan re-runs stages 1&ndash;4. A finding that no longer reproduces is auto-verified; a
      scanner-driven reopen only fires from <span class="mono">verified_fixed</span> or <span class="mono">failed</span>,
      never from an operator-closed decision.</p>
    </div>
    <div class="card" style="width:262px;background:var(--ambersoft);border-color:#F3D08A">
      <h4>Human in the loop</h4>
      <p>Automation never bypasses approval, a maintenance window, a change freeze or a rollout ring.</p>
    </div>
  </div>
</div>`;

// ---------------------------------------------------------------- 3 deployment
const panel = (t, sub, body) => `
  <div class="card" style="flex:1;display:flex;flex-direction:column;gap:8px;padding:10px">
    <div><h4 style="margin-bottom:2px;font-size:13.5px">${t}</h4><p style="font-size:11.5px">${sub}</p></div>
    ${body}
  </div>`;
const node = (t, s = "") => `<div style="border:1px solid var(--line);border-radius:6px;padding:6px 7px;background:#fff;text-align:center">
  <div style="font-size:12px;font-weight:600;color:var(--ink);line-height:1.25">${t}</div>
  ${s ? `<div style="font-size:10.8px;color:var(--muted);margin-top:2px;line-height:1.2">${s}</div>` : ""}</div>`;
const down = `<div style="text-align:center;color:var(--line);font-size:11px;line-height:1">&darr;</div>`;

pages["deploy"] = `
<div class="canvas">
  <div class="row" style="align-items:stretch">
    ${panel("A. Windows-native", "Primary path: no WSL, no Docker, no Linux.", `
      ${node("Browser", "localhost:3000")}${down}
      ${node("Next.js console", "next start &middot; :3000")}${down}
      ${node("Express API", "node dist/main.js &middot; :3001")}${down}
      ${node("SQLite dev.db", "schema.sqlite.prisma")}
      <div class="chips" style="margin-top:4px"><span class="chip s">data/pki</span><span class="chip s">evidence</span><span class="chip s">agent/dist</span></div>
    `)}
    ${panel("B. Docker Compose", "Full on-prem stack, PostgreSQL and Redis.", `
      ${node("Console TLS", "nginx &middot; profile tls")}${down}
      ${node("frontend", "Next.js standalone")}${down}
      ${node("backend", "migrate &rarr; seed &rarr; serve")}${down}
      ${node("postgres :5432", "native Json columns")}
      <div class="chips" style="margin-top:4px"><span class="chip s">redis</span><span class="chip s">minio</span><span class="chip a">awx</span></div>
    `)}
    ${panel("C. Air-gapped", "No egress: every artefact is signed and mirrored.", `
      ${node("Offline intel bundle", "Ed25519 signature")}${down}
      ${node("POST /intel/import", "verify before write")}${down}
      ${node("Local mirrors", "Trivy &middot; MSU &middot; posture &middot; agent")}${down}
      ${node("Fleet", "pulls from the server only")}
      <div class="chips" style="margin-top:4px"><span class="chip s">GC of stale bundles</span></div>
    `)}
  </div>
  <div class="legend" style="margin-top:12px">
    <span><i style="background:var(--tealsoft);border:1px solid #B7DDD6"></i>shipped and exercised</span>
    <span><i style="background:var(--ambersoft);border:1px solid #F3D08A"></i>optional / profile-gated</span>
  </div>
</div>`;

export { pages, CSS, OUT };
