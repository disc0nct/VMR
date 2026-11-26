/**
 * Failure diagnostics: WHY a remediation failed verification/execution and
 * WHAT the operator should do about it — per scenario, in plain English.
 *
 * Every classifier below is a pure function of the task row (status, action,
 * exit code, stdout slice, error/verification evidence). diagnoseTaskFailure
 * returns null for non-failures (success/verified/live/cancelled/rolled_back/
 * rejected are decisions or healthy states, not failures). The remediations
 * table and the finding drawer render the { cause, action } pair so the
 * operator never has to decode exit codes or manager prose.
 *
 * Signal budget: stdout is sliced to 8KB before matching (payloads can be
 * megabytes; all diagnostic signals live in the head/tail — tail included
 * via a tail slice).
 */
export interface TaskDiagnosis {
  code: string;
  cause: string;
  detail?: string;
  action: string;
  retryable: boolean;
}

const HEAD = 4000;
const TAIL = 4000;

function scanText(stdout: unknown): string {
  const s = String(stdout || '');
  if (s.length <= HEAD + TAIL) return s;
  return s.slice(0, HEAD) + '\n' + s.slice(-TAIL);
}

function norm(s: unknown): string {
  return String(s ?? '').toLowerCase();
}

export function diagnoseTaskFailure(t: any): TaskDiagnosis | null {
  const status = String(t?.status || '');
  if (!['failed', 'verify_failed'].includes(status)) return null;
  const action = String(t?.action || '');
  const rj: any = (() => {
    const r = (t as any)?.resultJson;
    if (!r) return {};
    if (typeof r === 'string') { try { return JSON.parse(r); } catch { return {}; } }
    return r;
  })();
  const exit = typeof rj.exitCode === 'number' ? rj.exitCode : undefined;
  const out = scanText(rj.stdout);
  const low = norm(out);
  const errorCode = String(rj.errorCode || '');
  const pkg = String(
    (() => { try {
      const p = rj.params || (typeof (t as any)?.paramsJson === 'string' ? JSON.parse((t as any).paramsJson) : (t as any)?.paramsJson);
      return p?.pkg || p?.name || p?.kb || '';
    } catch { return ''; } })(),
  );
  const ver: any = rj.verification || {};
  const installed = String(ver.installedVersion || '');
  const target = String(ver.targetVersion || '');

  // 1. Explicit machine codes stamped by the pipeline win (most precise).
  if (errorCode === 'NOT_APPLICABLE' || ((/not applicable|0x80240017|dism error 50/i.test(out)) && action === 'patch_install')) {
    return {
      code: 'NOT_APPLICABLE',
      cause: `This update does not apply to the host (wrong build/edition, already superseded, or servicing stack too old) — nothing was changed.`,
      detail: rj.errorDetail ? String(rj.errorDetail).slice(0, 220) : undefined,
      action: 'Pick a build-accurate KB for this host (KB lookup ranks by OS/arch), or dismiss the finding if the update is superseded. Do not retry the same KB.',
      retryable: false,
    };
  }
  if (errorCode === 'TOOL_MISSING' || exit === 127 || /commandnotfound|not recognized as an internal/i.test(low.replace(/[\s_\-]+/g, ''))) {
    const mgr = /winget|choco|dism|apt|dpkg|yum|dnf|rpm|zypper|pacman|pip|npm|wusa/i.exec(out)?.[0] || 'package manager';
    return {
      code: 'TOOL_MISSING',
      cause: `The ${mgr} command was not found on the host — the install step never ran.`,
      action: `Install ${mgr} on the host (or fix PATH for the agent service account), then re-dispatch the task. If the host genuinely has no supported manager, use the offline-package fallback or handle it manually.`,
      retryable: true,
    };
  }
  if (errorCode === 'MANAGER_MISSING' || /manager.?gate|MANAGER_MISSING/.test(errorCode + out)) {
    return {
      code: 'MANAGER_MISSING',
      cause: 'The host reported none of the package managers this action needs.',
      detail: rj.errorDetail ? String(rj.errorDetail).slice(0, 220) : undefined,
      action: 'Provision a supported manager on the host (the dispatch gate names the missing one), or switch the task to an action the host supports. Then re-dispatch.',
      retryable: false,
    };
  }
  if (errorCode === 'KB_NOT_CATALOGUED' || /KB_NOT_CATALOGUED/.test(errorCode)) {
    return {
      code: 'KB_NOT_CATALOGUED',
      cause: 'The KB has no cached MSU on this server, so dispatch was refused before anything ran.',
      detail: rj.errorDetail ? String(rj.errorDetail).slice(0, 220) : undefined,
      action: 'Fetch or upload the .msu for this KB (Remediate KB… → Fetch from Microsoft, or air-gap upload), then re-dispatch.',
      retryable: false,
    };
  }
  if (errorCode === 'FALLBACK_BLOCKED' || /FALLBACK_BLOCKED/.test(errorCode)) {
    return {
      code: 'FALLBACK_BLOCKED',
      cause: 'Third-party offline bundles require explicit tenant opt-in, which is off.',
      action: 'Enable allowThirdPartyFallback + offline_pkg_install in the tenant auto_remediate policy (Policies page), then re-dispatch. This is a policy decision, not a host problem.',
      retryable: false,
    };
  }

  // Explicit pipeline stamps beat stdout patterns: a landed upgrade flagged
  // dependency-conflicts (exit 0) must not classify as a resolver refusal.
  if ((rj as any).needsAttention === 'dependency-conflicts') {
    return {
      code: 'DEPENDENCY_CONFLICT',
      cause: 'The upgrade landed but broke package consumers (dependency errors in output).',
      action: 'Review which dependents broke (see stdout), upgrade or pin them to compatible ranges, and re-verify. If the breakage is acceptable, verify manually with a note.',
      retryable: false,
    };
  }

  // 2. Package-manager locks (transient — never delete lock files blindly).
  if (/could not get lock|unable to lock|dpkg.*lock|lock-frontend|lock not obtained|waiting for.*lock/i.test(out)) {
    return {
      code: 'PKG_LOCK',
      cause: 'Another package operation holds the apt/dpkg lock (often unattended-upgrades or a concurrent install).',
      action: 'Wait for the other process to finish (check ps/top on the host), then re-dispatch. Do NOT delete /var/lib/dpkg/lock* while apt is running — that corrupts the package database.',
      retryable: true,
    };
  }

  // 3. apt/dpkg hard failures (exit 100 family).
  if (exit === 100 || /E:\s*(unable to locate|unable to fetch|held packages|broken packages|unmet dependencies|you have held broken)|dpkg: error/i.test(out)) {
    const m = /E:\s*([^\n]{0,140})/i.exec(out);
    return {
      code: 'APT_FAILED',
      cause: `apt/dpkg refused the operation${m ? `: ${m[1].trim()}` : ''}.`,
      detail: pkg ? `Package: ${pkg}.` : undefined,
      action: 'On the host: run `apt-get update`, then retry the exact install by hand to see the full resolver output. Fix held/broken packages (`apt-mark showhold`, `apt --fix-broken install`), ensure the package exists in the configured suite, then re-dispatch.',
      retryable: true,
    };
  }

  // 4b. pip: required version not satisfiable (live Lubuntu: Werkzeug==3.1.6
  // on Python 3.8 — pip lists versions but none match requires-python).
  {
    const m = /could not find a version that satisfies the requirement (\S+)/i.exec(out);
    if (m) {
      const req = m[1].replace(/^[`'"]|[`'";.,]+$/g, '');
      return {
        code: 'PIP_NO_MATCHING_VERSION',
        cause: `pip has no build of ${req} for this host (wrong Python version, yanked release, or no PyPI reachability).`,
        detail: pkg ? `Package: ${pkg}.` : undefined,
        action: 'On the host: check `python3 --version` against the package requires-python, and `pip index versions <pkg>` (or try the install by hand) to see why nothing matches. Upgrade Python, pin a compatible release, or point pip at a reachable index — then re-dispatch.',
        retryable: false,
      };
    }
  }

  // 4. pip resolver conflicts.
  if (/resolutionimpossible|cannot install|conflicting dependencies|requires .* but .* installed|ERROR:\s*\S+.*requires/i.test(out)) {
    const m = /ERROR:\s*([^\n]{0,160})/i.exec(out);
    return {
      code: 'PIP_CONFLICT',
      cause: `pip's resolver refused: upgrading would break installed dependents${m ? ` (${m[1].trim().slice(0, 120)})` : ''}.`,
      detail: pkg ? `Package: ${pkg}.` : undefined,
      action: 'Upgrade the conflicting dependents together (one task per package still serializes safely), pin mutually compatible versions, or isolate the app in a venv. Re-running the same single-package upgrade will fail identically.',
      retryable: false,
    };
  }

  // 5. Network / repo reachability.
  if (typeof exit === 'number' && [6, 7, 28].includes(exit) ||
    /temporary failure|network is unreachable|connection (timed out|refused|reset)|could not resolve|failed to fetch.*(timed out|connection)|curl:\s*\(\d+\)/i.test(out)) {
    return {
      code: 'NETWORK',
      cause: 'The host could not reach the package repository (DNS, route, proxy, or repo outage).',
      action: 'On the host: check DNS (`nslookup`), default route, and proxy env for the agent account; retry the download by hand (curl/wget). Re-dispatch once the repo is reachable. Nothing is half-installed by a failed fetch.',
      retryable: true,
    };
  }

  // 6. Agent silence (timeout sweeper stamp).
  if ((rj as any).timeout === true || errorCode === 'timeout' || /no agent result within/i.test(out)) {
    return {
      code: 'TIMEOUT',
      cause: `No agent result within budget${rj.reason ? ` — ${String(rj.reason).slice(0, 120)}` : ' (agent silent, hung, or its result queue stalled)'}.`,
      action: 'Check the agent is online (Devices page heartbeat) and not wedged mid-install; look for a stuck package lock on the host. Then re-dispatch — a fresh budget starts. If it times out twice, investigate the host before a third try.',
      retryable: true,
    };
  }

  // 7. Candidate probe failure is not a version shortfall: the host could not
  // prove what its repositories offer, so blindly retrying the same task is not
  // a remedy. This explicit signal must win over the generic VERSION_SHORT arm.
  if (errorCode === 'CANDIDATE_UNREACHABLE' || rj.pkgPreflight?.status === 'unreachable' || ver.candidateVerdict?.reason === 'candidate-unreachable') {
    return {
      code: 'CANDIDATE_UNREACHABLE',
      cause: 'The host could not determine its configured apt candidate after the update attempt.',
      detail: rj.errorDetail ? String(rj.errorDetail).slice(0, 220) : (rj.pkgPreflight?.detail ? String(rj.pkgPreflight.detail).slice(0, 220) : undefined),
      action: 'Fix the host\'s apt sources and repository reachability, run `apt-get update`, then obtain a fresh result or re-dispatch. Retrying without refreshing candidate evidence is not useful.',
      retryable: false,
    };
  }
  if (errorCode === 'CANDIDATE_BELOW_TARGET' || ver.candidateVerdict?.reason === 'candidate-below-target' || rj.verifyFailed?.reason === 'candidate-below-target') {
    return {
      code: 'CANDIDATE_BELOW_TARGET',
      cause: `The configured apt candidate ${ver.candidateVersion || rj.pkgPreflight?.candidate || 'is below the required version'} is already installed and cannot reach the required ${ver.targetVersion || target || 'target'}.`,
      action: 'Refresh the host\'s apt metadata and configure a repository that offers the required version or newer, or correct the task target if it does not exist for this distro. Then create a fresh task.',
      retryable: false,
    };
  }

  // 8. Version shortfall (verified false: installed still older than required).
  if (installed && target && target !== 'latest') {
    return {
      code: 'VERSION_SHORT',
      cause: `Installed ${installed} is still older than the required ${target} — the command ran, but the host has no newer build of this package.`,
      detail: 'Common with kernel CVEs (fixed only in newer versioned packages, not same-name upgrades) and stale repo metadata.',
      action: 'Run the package manager refresh on the host (`apt-get update`), check whether any repo offers the required build, and correct the task targetVersion if it names a build that does not exist for this distro. Then re-dispatch.',
      retryable: true,
    };
  }

  // 8. Verification inconclusive (attempt cap parked the task).
  if (status === 'verify_failed' || (rj as any).verifyInconclusive === true) {
    const reason = String(ver.absenceReason || rj.absenceReason || 'inconclusive');
    return {
      code: 'VERIFY_INCONCLUSIVE',
      cause: `Automatic verification could not prove the fix (${reason.replace(/-/g, ' ')}) and parked the task for a human.`,
      detail: 'The command itself may have succeeded — only the proof is missing (no version to compare, no re-scan signal, agent gave no usable stdout).',
      action: 'Inspect the host state directly (package version / file presence), then either Verify again, roll back, or dismiss the finding with a reason. Do not blindly re-dispatch: without new evidence it will park again.',
      retryable: false,
    };
  }

  // Fallback: failed with no recognized signal — say so honestly.
  if (typeof exit === 'number') {
    return {
      code: 'EXIT_' + exit,
      cause: `The command exited with code ${exit} and no recognized error pattern.`,
      detail: out ? String(out).slice(0, 220) : undefined,
      action: 'Open the task details, read the full stdout tail, and run the same command by hand on the host to see the real error. Then fix the underlying cause and re-dispatch.',
      retryable: true,
    };
  }
  return {
    code: 'UNKNOWN',
    cause: 'The task failed without a recorded exit code or recognizable output.',
    action: 'Check whether the agent ever picked the task up (heartbeat/commands). If it never ran, re-dispatch; if it ran silently, inspect the host logs, then retry once before escalating.',
    retryable: true,
  };
}
