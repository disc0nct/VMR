package main

import "strings"

// hostSlug turns a hostname into the readable middle segment of a Host ID.
// It matches backend/src/lib/host-id.ts: lowercase, non-alphanumerics collapse
// to one dash, edges trimmed, 24-character cap, "host" fallback.
func hostSlug(hostname string) string {
	lower := strings.ToLower(strings.TrimSpace(hostname))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 24 {
		out = strings.TrimRight(out[:24], "-")
	}
	if out == "" {
		return "host"
	}
	return out
}

// deriveHostID is the agent-side fallback for a startup banner when config.json
// predates the stored hostId. The server is the authority once it returns one.
// The device key remains the auth identity; only this label is human-facing.
func deriveHostID(hostname, deviceID string) string {
	compact := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return -1
		}
	}, deviceID)
	if len(compact) > 8 {
		compact = compact[len(compact)-8:]
	}
	if compact == "" {
		compact = "00000000"
	}
	for len(compact) < 8 {
		compact = "0" + compact
	}
	return "HOST-" + hostSlug(hostname) + "-" + strings.ToUpper(compact)
}
