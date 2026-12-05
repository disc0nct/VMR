/** SVG-heavy diagrams, laid out on a 1000 px design width (≈7 pt body text at 16 cm). */

const P = {
  ink: "#0F172A", body: "#334155", muted: "#64748B", line: "#CBD5E1",
  teal: "#0F766E", tealSoft: "#E6F4F1", tealLine: "#8FCFC4",
  amber: "#B45309", amberSoft: "#FEF3C7", amberLine: "#F3D08A",
  red: "#B91C1C", redSoft: "#FEE2E2", redLine: "#F3B4B4",
  violet: "#5B21B6", violetSoft: "#EDE9FE",
  slate50: "#F8FAFC", slate100: "#F1F5F9", slate200: "#E2E8F0",
};

const svgOpen = (w, h) =>
  `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Inter, sans-serif">`;

const defs = `
<defs>
  <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
    <path d="M0 0 L8 4 L0 8 z" fill="${P.muted}"/>
  </marker>
  <marker id="arrowT" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
    <path d="M0 0 L8 4 L0 8 z" fill="${P.teal}"/>
  </marker>
  <marker id="arrowA" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
    <path d="M0 0 L8 4 L0 8 z" fill="${P.amber}"/>
  </marker>
</defs>`;

const path = (d, opts = {}) =>
  `<path d="${d}" fill="none" stroke="${opts.stroke || P.line}" stroke-width="${opts.w || 1.3}"
     ${opts.dash ? `stroke-dasharray="${opts.dash}"` : ""} marker-end="url(#${opts.marker || "arrow"})"/>`;

const label = (x, y, t, opts = {}) =>
  `<text x="${x}" y="${y}" font-size="${opts.size || 10.5}" fill="${opts.fill || P.muted}"
     text-anchor="${opts.anchor || "middle"}" ${opts.bold ? 'font-weight="700"' : ""}>${t}</text>`;

const entity = (x, y, w, h, title, rows, opts = {}) => {
  const fill = opts.fill || "#FFFFFF";
  const stroke = opts.stroke || P.line;
  const head = opts.head || P.teal;
  let s = `<g>
    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="1.3"/>
    <path d="M${x} ${y + 27} h${w}" stroke="${stroke}" stroke-width="1"/>
    <text x="${x + 10}" y="${y + 19}" font-size="13" font-weight="700" fill="${head}">${title}</text>`;
  rows.forEach((r, i) => {
    const yy = y + 44 + i * 17;
    const mono = r.startsWith("*") ? `font-family="Consolas, monospace"` : "";
    const txt = r.replace(/^\*/, "");
    s += `<text x="${x + 10}" y="${yy}" font-size="11.6" fill="${P.body}" ${mono}>${txt}</text>`;
  });
  return s + `</g>`;
};

// ------------------------------------------------------------------ ERD
export const erd = `
<div class="canvas" style="padding:0">
${svgOpen(1000, 800)}
${defs}
${entity(350, 14, 300, 78, "Tenant", ["*id  PK", "name, slug, createdAt"], { head: P.ink })}
${entity(18, 150, 292, 112, "User", ["*id  PK", "email, role", "mfaSecret, passwordHash", "tenantId  FK"] )}
${entity(354, 150, 292, 128, "Device", ["*id  PK", "hostname, os, group", "criticality, exposure, status", "certFingerprint (pinned)", "tenantId  FK"], { head: P.ink })}
${entity(690, 150, 292, 112, "Policy", ["*id  PK", "type, enabled", "configJson (window / SLA)", "tenantId  FK"])}
${entity(18, 342, 292, 106, "Software", ["*id  PK", "name, version, ecosystem", "source (deb / rpm / msrc)", "deviceId  FK"])}
${entity(354, 342, 292, 145, "Finding", ["*id  PK", "status, severity, riskScore", "slaDue, kev, exploitMaturity", "evidenceKind / Pkg / Kb", "deviceId  FK", "vulnerabilityId  FK"], { head: P.ink, stroke: P.teal })}
${entity(690, 342, 292, 106, "Vulnerability", ["*id  PK", "cveId (unique), cvss, kev", "epss, fixedVersions", "severity, references"])}
${entity(354, 540, 292, 128, "RemediationTask", ["*id  PK", "action, paramsJson, status", "approvalsJson, windowId", "payloadHash + signature", "findingId  FK"], { head: P.ink, stroke: P.amber, fill: "#FFFDF7" })}
<g>
  <rect x="18" y="540" width="292" height="128" rx="7" fill="${P.slate50}" stroke="${P.line}" stroke-dasharray="5 4"/>
  <text x="30" y="564" font-size="12" font-weight="700" fill="${P.muted}">22 further models</text>
  <text x="30" y="584" font-size="11.2" fill="${P.body}">PostureAudit · PostureFinding</text>
  <text x="30" y="601" font-size="11.2" fill="${P.body}">LifecycleRelease · EolException</text>
  <text x="30" y="618" font-size="11.2" fill="${P.body}">Patch · MsrcClaim · Scan</text>
  <text x="30" y="635" font-size="11.2" fill="${P.body}">OperationRun/Outbox · SecretVault</text>
  <text x="30" y="652" font-size="11.2" fill="${P.body}">IdempotencyKey · CommandNonce</text>
</g>
<g>
  <rect x="18" y="706" width="964" height="76" rx="7" fill="#FCFBFE" stroke="#CFC2F5" stroke-width="1.3"/>
  <text x="30" y="728" font-size="13" font-weight="700" fill="${P.violet}">AuditEvent</text>
  <text x="30" y="748" font-size="11.4" fill="${P.body}">id PK · tenantId · actorId · action · targetType / targetId · beforeJson / afterJson · hashChain · prevHash · createdAt</text>
  <text x="30" y="765" font-size="11.4" font-family="Consolas, monospace" fill="${P.body}">hash = sha256(prevHash ‖ event)   ·   prevHash</text>
</g>
${path("M350 53 H164 V150")}
${label(240, 45, "1…N", { anchor: "start" })}
${path("M500 92 V150")}
${label(508, 128, "1…N", { anchor: "start" })}
${path("M650 53 H836 V150")}
${label(760, 45, "1…N", { anchor: "start" })}
${path("M354 214 H332 V320 H164 V342")}
${path("M480 278 V342")}
${label(488, 316, "1…N", { anchor: "start" })}
${path("M690 396 H646", { marker: "arrowT", stroke: P.teal })}
${label(668, 388, "N…1")}
${path("M500 487 V540", { marker: "arrowA", stroke: P.amber })}
${label(508, 520, "1…N", { anchor: "start" })}
${path("M500 668 V706", { stroke: P.violet, dash: "4 3" })}
${label(512, 694, "every mutation appends", { anchor: "start", fill: P.violet })}
</svg>
</div>`;

// ------------------------------------------------------------------ state machine
const st = (x, y, w, title, sub, tone = "slate") => {
  const map = {
    teal: [P.tealSoft, P.tealLine, P.teal],
    amber: ["#FFFDF7", P.amberLine, P.amber],
    red: [P.redSoft, P.redLine, P.red],
    slate: [P.slate50, P.line, P.ink],
  };
  const [f, s, t] = map[tone];
  return `<g>
    <rect x="${x}" y="${y}" width="${w}" height="56" rx="7" fill="${f}" stroke="${s}" stroke-width="1.4"/>
    <text x="${x + w / 2}" y="${y + 23}" text-anchor="middle" font-size="12.6" font-weight="700" fill="${t}">${title}</text>
    <text x="${x + w / 2}" y="${y + 41}" text-anchor="middle" font-size="10.4" fill="${P.muted}">${sub}</text>
  </g>`;
};

export const stateMachine = `
<div class="canvas" style="padding:0">
${svgOpen(1000, 470)}
${defs}
${st(22, 40, 150, "pending_approval", "waiting for approver", "amber")}
${st(183, 40, 150, "scheduled", "gates pending", "teal")}
${st(344, 40, 150, "dispatched", "signed and sent", "teal")}
${st(505, 40, 150, "executing", "agent running", "teal")}
${st(666, 40, 150, "success", "target reported ok", "teal")}
${st(827, 40, 150, "verified", "post-check proved", "teal")}
${st(22, 210, 140, "rejected", "terminal", "red")}
${st(183, 210, 140, "cancelled", "terminal", "red")}
${st(505, 210, 140, "failed", "precheck / runtime", "red")}
${st(666, 210, 140, "rolled_back", "reversal executed", "red")}
${st(827, 210, 140, "verify_failed", "drift detected", "red")}

${path("M172 68 H183")}
${label(177, 58, "", { size: 9 })}
${path("M333 68 H344")}
${path("M494 68 H505")}
${path("M655 68 H666")}
${path("M816 68 H827")}

${path("M97 96 V210")}
${label(103, 168, "reject", { anchor: "start" })}
${path("M258 96 V210")}
${label(264, 168, "cancel", { anchor: "start" })}
${path("M580 96 V210")}
${label(586, 168, "precheck / exit≠0", { anchor: "start" })}
${path("M741 96 V210")}
${label(747, 190, "rollback", { anchor: "start" })}
${path("M800 96 V160 H900 V210")}
${label(905, 160, "drift", { anchor: "start" })}
${path("M645 238 H666")}
${label(655, 232, "", { size: 9 })}

<g>
  <rect x="22" y="300" width="956" height="140" rx="8" fill="${P.slate50}" stroke="${P.line}" stroke-dasharray="5 4"/>
  <text x="38" y="324" font-size="12.4" font-weight="700" fill="${P.ink}">Gates that block a task without pretending it ran</text>
  <text x="38" y="346" font-size="11.2" fill="${P.body}">• change freeze active for the device group → dispatch refused with 423; the task stays <tspan font-family="Consolas, monospace">scheduled</tspan> and runs after the freeze lifts</text>
  <text x="38" y="364" font-size="11.2" fill="${P.body}">• outside the maintenance window → same refusal, evaluated in the policy timezone, across midnight, minus blackout dates</text>
  <text x="38" y="382" font-size="11.2" fill="${P.body}">• rollout ring not yet proven → the next group waits for a verified success on the same CVE in the previous group</text>
  <text x="38" y="400" font-size="11.2" fill="${P.body}">• no result within the timeout → <tspan font-family="Consolas, monospace">task-timeouts</tspan> fails it explicitly instead of leaving it <tspan font-family="Consolas, monospace">executing</tspan> forever</text>
  <text x="38" y="420" font-size="11.2" fill="${P.body}">• a task can only reach <tspan font-family="Consolas, monospace">verified</tspan> through a post-check that re-reads the target, never through the executor's exit code alone</text>
</g>
</svg>
</div>`;

// ------------------------------------------------------------------ sequence
const LIFE = [
  { x: 78, t: "Operator" },
  { x: 288, t: "Console" },
  { x: 508, t: "API" },
  { x: 728, t: "Worker" },
  { x: 920, t: "Agent / target" },
];

const msg = (y, from, to, text, opts = {}) => {
  const a = LIFE[from].x, b = LIFE[to].x;
  const dashed = opts.dash ? 'stroke-dasharray="5 4"' : "";
  const color = opts.color || P.muted;
  const x1 = a + (b > a ? 24 : -24), x2 = b + (b > a ? -24 : 24);
  return `<line x1="${x1}" y1="${y}" x2="${x2}" y2="${y}" stroke="${color}" stroke-width="1.2" ${dashed} marker-end="url(#arrow)"/>
    <text x="${(x1 + x2) / 2}" y="${y - 6}" text-anchor="middle" font-size="11" fill="${P.body}">${text}</text>`;
};

export const sequence = `
<div class="canvas" style="padding:0">
${svgOpen(1000, 790)}
${defs}
${LIFE.map((l) => `
  <rect x="${l.x - 62}" y="18" width="124" height="30" rx="6" fill="${P.ink}"/>
  <text x="${l.x}" y="38" text-anchor="middle" font-size="11.8" font-weight="600" fill="#fff">${l.t}</text>
  <line x1="${l.x}" y1="48" x2="${l.x}" y2="730" stroke="${P.line}" stroke-width="1" stroke-dasharray="4 4"/>`).join("")}

${msg(96, 0, 1, "open Remediate (action, package)")}
${msg(134, 1, 2, "POST /remediations + JWT")}
<rect x="430" y="152" width="330" height="52" rx="6" fill="${P.slate50}" stroke="${P.line}"/>
<text x="442" y="170" font-size="11" fill="${P.body}">3  RBAC → freeze → window → ring</text>
<text x="442" y="187" font-size="11" fill="${P.body}">    → two-approval rule → payload hash</text>
${msg(224, 2, 1, "201 pending_approval")}
${msg(262, 0, 1, "approve (×2 when required)")}
${msg(300, 1, 2, "POST /:id/approve")}
${msg(338, 2, 1, "scheduled · approvals audited")}
${msg(376, 3, 2, "auto-dispatch: gates re-checked")}
${msg(414, 2, 3, "claim task (lease) + sign")}
${msg(452, 2, 4, "signed envelope (Ed25519)", { color: P.teal })}
${msg(490, 4, 2, "result + pre/post state", { color: P.teal })}
${msg(528, 2, 3, "post-check + rescan")}
${msg(566, 3, 4, "verify version / KB / service")}
${msg(604, 4, 2, "evidence bundle")}
${msg(642, 2, 1, "verified / failed / rolled_back", { color: P.teal })}
${msg(680, 2, 2, "append AuditEvent", { dash: true, color: P.violet })}
<rect x="40" y="712" width="920" height="60" rx="7" fill="${P.amberSoft}" stroke="${P.amberLine}"/>
<text x="54" y="733" font-size="11.8" font-weight="700" fill="${P.amber}">The agent never receives a bare shell command</text>
<text x="54" y="752" font-size="11" fill="${P.body}">Every envelope names a bounded action and carries the hash the agent re-computes before executing. An action it cannot map is refused and the refusal is uploaded as evidence.</text>
</svg>
</div>`;

// ------------------------------------------------------------------ trust zones
const zoneBox = (x, y, w, h, title, rows, opts = {}) => {
  let s = `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="8" fill="${opts.fill || "#fff"}" stroke="${opts.stroke || P.line}" stroke-dasharray="${opts.dash || "6 4"}"/>`;
  if (title) s += `<text x="${x + 12}" y="${y + 20}" font-size="10.8" font-weight="700" fill="${opts.titleFill || P.muted}" letter-spacing="0.08em">${title}</text>`;
  rows.forEach((r, i) => {
    const yy = y + (title ? 40 : 22) + i * 18;
    s += `<text x="${x + 12}" y="${yy}" font-size="${r.bold ? 12 : 11.2}" fill="${r.bold ? P.ink : P.body}" font-weight="${r.bold ? 600 : 400}">${r.text || r}</text>`;
  });
  return s;
};

export const zones = `
<div class="canvas" style="padding:0">
${svgOpen(1000, 700)}
${defs}
<rect x="10" y="10" width="470" height="250" rx="12" fill="${P.slate50}" stroke="${P.line}" stroke-dasharray="7 5"/>
<text x="26" y="32" font-size="10.8" font-weight="700" fill="${P.muted}" letter-spacing="0.08em">ZONE 1 · OPERATOR WORKSTATION</text>
<rect x="34" y="48" width="422" height="76" rx="7" fill="#fff" stroke="${P.line}"/>
<text x="48" y="70" font-size="12" font-weight="600" fill="${P.ink}">Browser</text>
<text x="48" y="88" font-size="10.9" fill="${P.muted}">httpOnly session cookie · CSP · no token in localStorage</text>
<text x="48" y="106" font-size="10.9" fill="${P.muted}">role decides which navigation entries even render</text>
<rect x="34" y="136" width="422" height="106" rx="7" fill="#fff" stroke="${P.line}"/>
<text x="48" y="158" font-size="12" font-weight="600" fill="${P.ink}">Credentials</text>
<text x="48" y="176" font-size="10.9" fill="${P.muted}">password + TOTP (RFC 6238), 6 digits, 30 s step</text>
<text x="48" y="194" font-size="10.9" fill="${P.muted}">lockout after repeated failures, session expiry</text>
<text x="48" y="212" font-size="10.9" fill="${P.muted}">read-only roles cannot write, by route and by nav</text>

<rect x="500" y="10" width="490" height="480" rx="12" fill="#fff" stroke="${P.tealLine}" stroke-dasharray="7 5"/>
<text x="516" y="32" font-size="10.8" font-weight="700" fill="${P.teal}" letter-spacing="0.08em">ZONE 2 · SERVER CORE (ONE HOST)</text>
${zoneBox(516, 46, 458, 66, "", [
  { text: "Express API — helmet, CORS allow-list, rate limit", bold: true },
  { text: "one error funnel: { error, code } — never a stack trace" },
], { dash: "1 0", fill: P.tealSoft, stroke: P.tealLine })}
${zoneBox(516, 122, 458, 58, "", [
  { text: "Domain modules + policy engine", bold: true },
  { text: "policy reads go through one scoped accessor" },
], { dash: "1 0" })}
${zoneBox(516, 190, 458, 58, "", [
  { text: "Prisma · SQLite or PostgreSQL", bold: true },
  { text: "configured DB down ⇒ 503, never a memory fallback" },
], { dash: "1 0" })}
${zoneBox(516, 258, 458, 58, "", [
  { text: "Audit chain (append-only, hash-linked)", bold: true },
  { text: "a failed append fails the mutation, not just the log" },
], { dash: "1 0", fill: P.violetSoft, stroke: "#CFC2F5" })}
${zoneBox(516, 326, 458, 58, "", [
  { text: "PKI · CA, CRL, Ed25519 command key", bold: true },
  { text: "fail-closed at import in production: no key, no boot" },
], { dash: "1 0" })}
${zoneBox(516, 394, 458, 86, "", [
  { text: "Workers in the same process", bold: true },
  { text: "lease-based claims: two schedulers cannot dispatch one task" },
  { text: "the database is the queue, not a side channel" },
], { dash: "1 0", fill: P.slate50 })}

<rect x="10" y="300" width="470" height="250" rx="12" fill="#fff" stroke="${P.line}" stroke-dasharray="7 5"/>
<text x="26" y="322" font-size="10.8" font-weight="700" fill="${P.muted}" letter-spacing="0.08em">ZONE 3 · MANAGED FLEET</text>
<rect x="34" y="338" width="422" height="62" rx="7" fill="${P.tealSoft}" stroke="${P.tealLine}"/>
<text x="48" y="360" font-size="12" font-weight="600" fill="${P.ink}">vmr-agent (Go, zero dependencies)</text>
<text x="48" y="378" font-size="10.9" fill="${P.body}">enrolled certificate pinned by fingerprint</text>
<rect x="34" y="410" width="422" height="120" rx="7" fill="#fff" stroke="${P.line}"/>
<text x="48" y="432" font-size="12" font-weight="600" fill="${P.ink}">Local capability</text>
<text x="48" y="450" font-size="10.9" fill="${P.muted}">inventory · trivy · osquery · posture</text>
<text x="48" y="468" font-size="10.9" fill="${P.muted}">bounded executor + rollback snapshot</text>
<text x="48" y="486" font-size="10.9" fill="${P.muted}">queues its own work while the server is unreachable</text>

<rect x="500" y="510" width="490" height="170" rx="12" fill="${P.amberSoft}" stroke="${P.amberLine}" stroke-dasharray="7 5"/>
<text x="516" y="532" font-size="10.8" font-weight="700" fill="${P.amber}" letter-spacing="0.08em">ZONE 4 · EXTERNAL / OPTIONAL</text>
<text x="516" y="556" font-size="11.2" fill="${P.body}">AWX / Ansible controller · Greenbone · OCS · GLPI</text>
<text x="516" y="576" font-size="11.2" fill="${P.body}">MSRC, EPSS, NVD feeds (egress) · SIEM forwarder (CEF)</text>
<text x="516" y="596" font-size="11.2" fill="${P.body}">webhooks · SMTP notifications</text>
<text x="516" y="624" font-size="10.9" fill="${P.muted}">All optional. With egress disabled the platform still detects,</text>
<text x="516" y="642" font-size="10.9" fill="${P.muted}">prioritises, remediates and proves from local mirrors alone.</text>

<line x1="456" y1="120" x2="516" y2="120" stroke="${P.teal}" stroke-width="1.5" marker-end="url(#arrowT)"/>
<text x="486" y="112" text-anchor="middle" font-size="10" fill="${P.teal}">TLS</text>
<line x1="456" y1="400" x2="516" y2="400" stroke="${P.teal}" stroke-width="1.5" marker-end="url(#arrowT)"/>
<text x="486" y="392" text-anchor="middle" font-size="10" fill="${P.teal}">mTLS</text>
<g>
  <rect x="10" y="570" width="470" height="118" rx="8" fill="${P.slate50}" stroke="${P.line}" stroke-dasharray="5 4"/>
  <text x="26" y="594" font-size="11.6" font-weight="700" fill="${P.ink}">Where each control actually lives</text>
  <text x="26" y="616" font-size="11" fill="${P.body}">Authentication: zone 1 → zone 2 (JWT + TOTP)</text>
  <text x="26" y="636" font-size="11" fill="${P.body}">Device identity: zone 3 → zone 2 (certificate fingerprint)</text>
  <text x="26" y="656" font-size="11" fill="${P.body}">Command integrity: zone 2 → zone 3 (Ed25519 envelope)</text>
  <text x="26" y="676" font-size="11" fill="${P.body}">Everything leaves a hash-linked audit entry in zone 2</text>
</g>
</svg>
</div>`;

// ------------------------------------------------------------------ risk & sla
export const risk = `
<div class="canvas">
  <div class="row" style="gap:12px;align-items:stretch">
    <div class="card grow" style="background:var(--slate50)">
      <div class="lbl" style="margin-bottom:6px">One derivation, every writer</div>
      <div class="mono" style="font-size:13.5px;color:var(--ink);line-height:1.55">
        risk = min(100, cvss&times;4 + (kev ? 20 : 0) + exploit&times;0.3<br>
        &nbsp;&nbsp;&nbsp;+ tier[criticality]&times;3 + exposure&times;0.2<br>
        &nbsp;&nbsp;&nbsp;+ (internetFacing ? 5 : 0) + businessModifier)
      </div>
      <p style="margin-top:8px">Computed by <span class="mono">computeRiskScore()</span> in a single module. Triage, ingest,
      auto-remediation, reporting and the UI read the stored value; none of them re-derive it.</p>
    </div>
    <div class="card" style="width:250px;background:var(--ambersoft);border-color:#F3D08A">
      <h4 style="color:#7C3E06">Why not CVSS alone</h4>
      <p style="color:#7C3E06">CVSS describes a defect, not a host. A 9.8 on an isolated lab box and a 7.5 that is on
      CISA KEV, exploited in the wild and running on a domain controller are not the same Tuesday.</p>
    </div>
  </div>

  <div class="row" style="gap:12px;margin-top:12px;align-items:stretch">
    <div class="card grow">
      <h4>Worked example — the T03 fixture</h4>
      <table class="flat">
        <tr><th>Input</th><th>Value</th><th>Contribution</th></tr>
        <tr><td>CVSS base</td><td>9.8</td><td>39.2</td></tr>
        <tr><td>CISA KEV</td><td>yes</td><td>+20.0</td></tr>
        <tr><td>Exploit maturity</td><td>9 / 10</td><td>+2.7</td></tr>
        <tr><td>Asset criticality</td><td>4 / 4</td><td>+30.0</td></tr>
        <tr><td>Exposure</td><td>default</td><td>+0.4</td></tr>
        <tr><td><b>Risk score</b></td><td></td><td><b>92</b></td></tr>
      </table>
    </div>
    <div class="card" style="width:360px">
      <h4>SLA policy</h4>
      <table class="flat">
        <tr><th>Condition</th><th>Window</th><th>Note</th></tr>
        <tr><td>KEV / CVSS 9+, risk 90+</td><td>1 d</td><td>slaChecker flags breach</td></tr>
        <tr><td>KEV / CVSS 9+, risk below 90</td><td>7 d</td><td>slaChecker flags breach</td></tr>
        <tr><td>risk 70 to 89</td><td>14 d</td><td>slaChecker flags breach</td></tr>
        <tr><td>risk 40 to 69</td><td>30 d</td><td>queue ordering</td></tr>
        <tr><td>risk below 40</td><td>60 d</td><td>queue ordering</td></tr>
        <tr><td>end-of-life OS</td><td>15 d cap</td><td>+15 risk uplift</td></tr>
      </table>
    </div>
  </div>

  <div class="row" style="gap:12px;margin-top:12px">
    <div class="card grow" style="background:var(--tealsoft);border-color:#B7DDD6">
      <h4>Deterministic ordering</h4>
      <p>The queue sorts on (riskScore, slaDue, kev, cvss) with a stable tiebreaker, so two analysts on two machines see
      the same first row. A finding whose SLA has passed is never silently re-sorted to the bottom.</p>
    </div>
    <div class="card grow">
      <h4>Recompute, don't drift</h4>
      <p>When CVSS, KEV or asset criticality changes, the stored risk and SLA are re-derived; a reconciliation script heals
      rows written by an older formula. Drift is a data bug, not a display bug.</p>
    </div>
  </div>
</div>`;

// ------------------------------------------------------------------ planning
export const gantt = `
<div class="canvas">
  <div style="display:grid;grid-template-columns:240px repeat(6,1fr);font-size:11px">
    <div></div>
    ${["Month 1", "Month 2", "Month 3", "Month 4", "Month 5", "Month 6"].map((m) => `<div style="text-align:center;color:var(--muted);padding-bottom:5px;font-size:10.5px">${m}</div>`).join("")}
    ${[
      ["Specification & threat model", 1, 1, "#E2E8F0", "#475569"],
      ["Platform skeleton (auth, RBAC, schema)", 1, 2, "#DDEEEB", "var(--teal)"],
      ["Inventory + detection pipeline", 2, 3, "#DDEEEB", "var(--teal)"],
      ["Prioritisation, SLA, intel feeds", 2, 3, "#DDEEEB", "var(--teal)"],
      ["Agent (Go), enrollment, command bus", 2, 4, "#E8E0FB", "var(--violet)"],
      ["Remediation engine & governance", 3, 4, "#FBEBC8", "var(--amber)"],
      ["Console, design system, accessibility", 3, 5, "#DDEEEB", "var(--teal)"],
      ["Evidence, reporting, audit chain", 4, 5, "#E8E0FB", "var(--violet)"],
      ["Hardening, field tests, contract suites", 4, 6, "#FBDCDC", "var(--red)"],
      ["Documentation & hand-over", 5, 6, "#E2E8F0", "#475569"],
    ].map(([name, a, b, fill, ink]) => `
      <div style="padding:6px 6px;border-top:1px solid #EEF2F7;color:var(--ink);font-weight:600;font-size:11px">${name}</div>
      <div style="grid-column:${a + 1} / ${b + 2};border-top:1px solid #EEF2F7;padding:5px 4px">
        <div style="height:14px;border-radius:3px;background:${fill};border-left:3px solid ${ink}"></div>
      </div>`).join("")}
  </div>
  <div class="legend" style="margin-top:10px">
    <span><i style="background:#DDEEEB;border-left:3px solid var(--teal)"></i>platform</span>
    <span><i style="background:#E8E0FB;border-left:3px solid var(--violet)"></i>agent / audit</span>
    <span><i style="background:#FBEBC8;border-left:3px solid var(--amber)"></i>remediation</span>
    <span><i style="background:#FBDCDC;border-left:3px solid var(--red)"></i>hardening</span>
  </div>
</div>`;

// ------------------------------------------------------------------ test pyramid
export const pyra = `
<div class="canvas">
  <div class="row" style="gap:16px;align-items:flex-start">
    <div style="width:560px;position:relative;height:420px">
      <div style="position:absolute;left:140px;top:0;width:280px;height:92px;clip-path:polygon(50% 0,100% 100%,0 100%);
        background:#FBDCDC;display:flex;align-items:flex-end;justify-content:center;padding-bottom:12px;">
        <div style="text-align:center"><div style="font-size:13px;font-weight:700;color:#8A1616">10 end-to-end scenarios</div>
        <div style="font-size:10.6px;color:#8A1616">T01–T10 · required 10/10 gate</div></div></div>
      <div style="position:absolute;left:96px;top:94px;width:368px;height:100px;clip-path:polygon(24% 0,76% 0,100% 100%,0 100%);
        background:#FBEBC8;display:flex;align-items:center;justify-content:center;">
        <div style="text-align:center;padding-top:12px"><div style="font-size:13px;font-weight:700;color:#7C3E06">5 PowerShell contract suites</div>
        <div style="font-size:10.4px;color:#7C3E06">smoke · backup/restore · agent build · Trivy sync · lifecycle</div></div></div>
      <div style="position:absolute;left:48px;top:196px;width:464px;height:104px;clip-path:polygon(19% 0,81% 0,100% 100%,0 100%);
        background:#DDEEEB;display:flex;align-items:center;justify-content:center;">
        <div style="text-align:center;padding-top:14px"><div style="font-size:13px;font-weight:700;color:#0B4F49">Integration &amp; behavioural suites</div>
        <div style="font-size:10.4px;color:#0B4F49">real HTTP, real Prisma, real hook host</div></div></div>
      <div style="position:absolute;left:0;top:302px;width:560px;height:118px;clip-path:polygon(15.5% 0,84.5% 0,100% 100%,0 100%);
        background:#EDF2F7;display:flex;align-items:center;justify-content:center;">
        <div style="text-align:center;padding-top:16px"><div style="font-size:13px;font-weight:700;color:var(--ink)">Unit &amp; property tests</div>
        <div style="font-size:10.4px;color:var(--body)">risk · windows · freeze · rings · approval · statuses · audit payload</div></div></div>
    </div>

    <div style="flex:1;display:flex;flex-direction:column;gap:8px">
      <div class="card"><div class="kpi">460</div><p>backend test files - every domain module ships its suite next to the code it guards.</p></div>
      <div class="card"><div class="kpi">109</div><p>frontend test files, run in Node through a React hook host rather than a browser DOM.</p></div>
      <div class="card"><div class="kpi">84</div><p>Go test files for the agent, including contract tests that read the compiled regexes and the dispatch table.</p></div>
      <div class="card" style="background:var(--slate50)"><h4 style="margin-bottom:3px">The rule that shapes the suite</h4>
      <p>A test that cannot fail is worse than no test: every new assertion is proved by reverting the fix and watching it go red.</p></div>
    </div>
  </div>
</div>`;

// ------------------------------------------------------------------ policy scoping
export const policy = `
<div class="canvas">
  <div class="row" style="gap:12px;align-items:stretch">
    <div class="card grow">
      <div class="lbl">Permissive — scope "override"</div>
      <p style="margin-bottom:8px">Auto-remediation thresholds, AWX routing, scan cadence.</p>
      <div style="border:1px solid var(--line);border-radius:8px;padding:9px;background:var(--slate50)">
        <div style="font-size:12px;font-weight:700;color:var(--ink)">Device in tenant A</div>
        <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap"><span class="chip t">tenant A policy</span><span class="chip" style="opacity:.45;text-decoration:line-through">default tenant policy</span></div>
        <p style="margin-top:8px">Only the tenant's own rows apply. No own policy &rArr; no privilege.</p>
      </div>
    </div>
    <div class="card grow">
      <div class="lbl">Restrictive — scope "union"</div>
      <p style="margin-bottom:8px">Change freeze, maintenance window, exclusions.</p>
      <div style="border:1px solid var(--line);border-radius:8px;padding:9px;background:var(--slate50)">
        <div style="font-size:12px;font-weight:700;color:var(--ink)">Device in tenant A</div>
        <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap"><span class="chip t">tenant A policy</span><span class="chip t">+ default tenant policy</span></div>
        <p style="margin-top:8px">Both apply. A tenant may add restrictions; it can never remove the global safety net.</p>
      </div>
    </div>
  </div>
  <div class="card" style="margin-top:12px;background:var(--redsoft);border-color:#F3B4B4">
    <h4 style="color:#8A1616">The defect this closes</h4>
    <p style="color:#7F1D1D">Every policy read used to be global: <span class="mono">policy.findMany({ where: { type, enabled: true } })</span>.
    Tenant A's auto-remediation threshold, windows, freezes and exclusions silently governed tenant B's fleet. One accessor now
    answers the question, and a raw global read is a review defect.</p>
  </div>
</div>`;
