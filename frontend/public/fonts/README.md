# Self-hosted UI fonts

These files are served from the console origin (`/fonts/...`) so an air-gapped
deployment renders the intended typography instead of falling back to system
fonts. They replaced the runtime `fonts.googleapis.com` stylesheet.

| File | Family | Weights | Source |
| --- | --- | --- | --- |
| `inter.woff2` | Inter | 400–600 (variable) | Google Fonts |
| `jetbrains-mono.woff2` | JetBrains Mono | 400–600 (variable) | Google Fonts |
| `space-grotesk.woff2` | Space Grotesk | 500–700 (variable) | Google Fonts |

All three families are licensed under the SIL Open Font License 1.1
(https://openfontlicense.org). The font files themselves stay under that
license; they are redistributed here unmodified as served by Google Fonts.
