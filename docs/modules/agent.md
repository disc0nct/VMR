# Agent — bootstrap: install scripts, artifact serving, mirrors, result keys

**Router:** `backend/src/modules/agent/routes.ts`
**Mounts:** `/api/v1/agent`, `/api/v1/agent/est` (in `backend/src/main.ts`)

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /install.ps1 | Windows install script (self-contained, `VMR_ENROLL_TOKEN` via env) | anonymous |
| GET | /install-win7.ps1 | Windows 7/2008 R2 variant (PowerShell 2.0 compatible, Go 1.20 build) | anonymous |
| GET | /install.sh | Linux install script | anonymous |
| GET | /server-urls | Server base URLs for the enrollment wizard (production = pinned list; dev also offers LAN addresses) | any authenticated role |
| GET | /collector.py | Python collector script (attachment) | anonymous |
| GET | /install-manifest | Signed artifact manifest (`signArtifactManifest`), allow-listed artifacts | anonymous |
| GET | /download/:file | Stream agent binaries (`vmr-agent-windows-amd64.exe`, `...-win7.exe`, `vmr-agent-linux-amd64`, `vmr-agent-linux-arm64`, `collect.py`) — allow-list, 404 names the build step | anonymous |
| GET | /downloads | List of downloadable artifacts + install routes | anonymous |
| GET | /msu/:kb | Stream cached KB .msu (requires catalog entry + file) | anonymous |
| GET | /msu-catalog | List catalogued KB numbers | anonymous |
| GET | /health | Health endpoint (enroll + install paths) | anonymous |
| GET | /trivy/manifest | Trivy engine availability (size + sha256) per os/arch, `unavailableReason` | anonymous |
| GET | /trivy/binary | Stream trivy engine (≥1MB floor check) | anonymous |
| GET | /trivy/db | Stream trivy-db seed archive (worker-owned) | anonymous |
| GET | /posture/manifest | Posture tool manifest (lynis/apotrope, pinned digests) | anonymous |
| GET | /posture/lynis | Stream Lynis tarball | anonymous |
| GET | /posture/apotrope | Stream Apotrope exe | anonymous |
| GET | /managers/manifest | Manager manifest (winget, choco, choco-legacy) | anonymous |
| GET | /managers/:kind | Stream manager installer | anonymous |
| GET | /packages/manifest | Staged per-app installers manifest | anonymous |
| GET | /packages/:app | Stream a staged installer (pass-through cache when `package_mirror_retain_server=false`) | anonymous |
| POST | /result-key/challenge | Mint result-key challenge bound to device+tenant (the AG-029 acknowledgement path) | device pin |
| POST | /result-key | Register the device-held result key (pin + proof); 409 when bound elsewhere | device pin |

## Main flows

- **Install:** `sendInstaller` → `verifyInstallerManifest` (origin pin, signature verify, staged remote bytes verified) → script generation.
- **Mirror serving:** all artifact paths resolve via `lib/agent-mirror.ts` per call (`msuDir`, `trivyDir`, `postureDir`, `managersDir`, `packagesDir`, `agentBinaryDir`).

## Related files

- `backend/src/lib/agent-mirror.ts`, `backend/src/lib/agent-binary.ts`, `backend/src/lib/artifact-manifest.ts`, `backend/src/lib/file-digest.ts`, `backend/src/lib/posture-meta.ts`, `backend/src/modules/auth/routes.ts` + `backend/src/modules/auth/est-pin.ts`, `backend/src/lib/result-proof.ts`, `backend/src/lib/pki.ts`.
