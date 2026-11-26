# UI system

How the console looks and how it gates. Two layers: the shared compound
library (HeroUI v3 over Tailwind v4), and the app's own primitives
(`components/ui.tsx`, `components/widgets.tsx`) plus the shell and permission
table.

## Design tokens (Tailwind v4)

`frontend/app/globals.css` `@theme` block mirrors the legacy Tailwind config so
every utility keeps working; every color resolves to the VMR `--*` variables:

| Tailwind utility | VMR var (light / dark) |
|---|---|
| `text-accent` | `--accent` `#0284C7` |
| `bg-app` | `--bg-app` `#F8FAFC` / `#0B0F1A` |
| `bg-surface` | `--bg-surface` `#FFFFFF` / dark variant |
| `text-sidebar` | `--text-sidebar` |
| `--text-2xs` | `10px` (used for the console's small print) |

Fonts: `--font-display` Space Grotesk, `--font-body` Inter (loaded via Google
Fonts in `app/layout.tsx`), `--font-mono` JetBrains Mono. Dark mode is the
`html.dark` class (`@custom-variant dark`).

## HeroUI v3 compounds (`@heroui/react`)

Used across the pages (see `frontend/app/page.tsx`, `app/users/page.tsx`,
`app/settings/page.tsx`):

- **Layout** — `Card` with compound parts `Card.Header` / `Card.Title` /
  `Card.Description` / `Card.Content` (and `padding="p-0"` variants).
- **Tables** — `Table` with `Table.Content` (aria-label, sortDescriptor),
  `Table.Header` (sticky, `Table.SortableColumnHeader`, `Table.ColumnResizer`,
  `Table.ResizableContainer` with `onResizeEnd` persisting widths), `Table.Body`,
  `Table.Row`, `Table.Cell`. `Table.ScrollContainer` + `ScrollShadow` for
  horizontal overflow.
- **Forms** — `TextField`/`TextField.Trigger` wrappers around `Input`,
  `Label`, `Select` (`Select.Trigger`, `Select.Value`, `Select.Indicator`,
  `Select.Popover` + `ListBox`/`ListBox.Item`), `Switch` with `Switch.Control`
  + `Switch.Thumb`, `Form`, `Button` (with `type`, `loading`, `isPending`).
- **Overlays** — `AlertDialog.Backdrop`/`Dialog`/`Header`/`Body`/`Footer`,
  `Alert`/`Tooltip`/`Popover`.
- **Misc** — `Chip` (colors success/danger/warning/default), `Skeleton`,
  `Spinner`, `Table`, `ProgressBar`, `Button` variants (`primary`,
  `outline`, `ghost`, `secondary`, `danger`, …).

Note the repo convention: HeroUI v3 renders from React Aria Components; pages
sometimes need a DOM-typed `HButton`/`HTable` adapter (see
`app/page.tsx:64-65`).

## Local primitives — `components/ui.tsx`

| Export | Use |
|---|---|
| `Button` | The shared styled button (variants incl. `ghost`) |
| `RefreshButton` | Refresh action with loading spinner |
| `Badge` | small count/status pill |
| `Card` | section card (non-compound) |
| `Stat` | big stat tile |
| `riskColor` | risk score → color string |
| `Meter` | progress meter (dashboard risk score, KEV exposure) |
| `Segments` | stacked progress segments (severity, online/offline) |
| `ErrorState` | retryable error card |
| `EmptyState` | empty list state (with icon, title, description, action) |
| `Skeleton` | loading placeholder |
| `CopyButton` | copy-to-clipboard (evidence, hashes) |
| `SectionLabel` | muted section label |

## Local widgets — `components/widgets.tsx`

Dashboard widgets: `KpiCard`, `RiskBurndown`, `KevCountdown`, `FindingStream`,
`RemediationKanban`, `EvidenceDiff`, `SeverityMix`, `OsMix`,
`EolPosture`, `ComplianceFooter`.

## Shell & providers

`app/layout.tsx` wraps `<ThemeProvider>` → `<AuthProvider>` → pages.

- **`components/theme-provider.tsx`** — theme state ("dark"|"light"),
  applies the class pre-paint via the inline script in `app/layout.tsx`
  (`localStorage["vmr-theme"]` wins; OS via `prefers-color-scheme`).
  Functional updates on toggle so rapid double-presses race-free.
- **`components/shell.tsx`** — `Shell` (sidebar + topbar + `<main>`),
  `NAV` (visibility via `canViewPage`), sidebar collapse on
  `<html data-sb="collapsed">`, `UserChip`, `PageHeader`, `Content`.
- **Sidebar collapse is pre-paint**: `app/layout.tsx`'s inline script reads
  `localStorage["vmr-sidebar-collapsed"]` and sets `data-sb="collapsed"`
  before first paint; React never owns that state.

## Permission table — `components/rbac.tsx`

Single canonical source: `PERM_MAP` (action → role array, written
**ascending** — `Viewer < Auditor < Analyst < Operator < TenantAdmin <
SuperAdmin`). Reads via `roleCan()` (unknown → deny), `MIN_ROLE_FOR`
(derived, `roles[0]`), `capabilityFor`/`useCapability` (decision + sentence),
`canViewPage` for nav. Page gates are `null` (auth) or an action string.

## Related

- Routes: [`routes.md`](routes.md) — gate column is the `rbac.tsx` row.
- Shared state contracts for list pages: `lib/filter-query.ts`,
  `lib/latest-request.ts` (roster read versions).
