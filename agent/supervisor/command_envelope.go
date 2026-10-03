package main

// AG-001 - the agent side of the ONE canonical command envelope.
//
// This file is the cross-language mirror of backend/src/lib/command-envelope.ts
// and shared/command-envelope.ts. The three MUST emit byte-identical canonical
// bytes for the same envelope or every genuine command is refused, so the shape
// is deliberately boring and explicit:
//
//   - top-level fields in the declared order
//     version, taskId, deviceId, tenantId, action, params, dryRun, nonce,
//     issuedAt, expiresAt, artifacts;
//   - nested object keys sorted lexicographically, arrays dense and ordered;
//   - numbers finite (NaN/Inf have no JSON representation);
//   - payloadHash and signature are NOT part of the signed bytes.
//
// The plan's published dry-run fixture pins the agreement:
//   canonical={"version":1,"taskId":"task-dry-1",...,"artifacts":[]}
//   payloadHash=6b0924ff122b7a406b268478dfff6d7d6662f60d8763dd83fd588a37951af44c

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrCommandActionNotAllowed marks the one refusal that is REPORTABLE to the server, and the
// distinction is the whole point of a sentinel rather than a string.
//
// Every other decode failure is malformed input and must stay silent: the heartbeat endpoint is
// unauthenticated on the LAN, so answering an arbitrary caller about why its envelope was
// rejected is both noise and a probe. But an action outside `commandAllowedActions` is not
// malformed - it is a well-formed command the server signed, naming an action this build will not
// execute. Without a way to tell those two apart, the agent logs the refusal and the server never
// learns of it: the task sits in `dispatched` until the timeout sweeper fails it, is re-queued, and
// is delivered again, for as many retries as the cap allows, occupying a delivery slot each time.
// On the platform that is indistinguishable from a slow host.
//
// Why identifying the refusal is not itself enough to report it: the gate runs INSIDE
// `decodeCommandEnvelope`, i.e. BEFORE the signature is verified. A caller who can reach the
// heartbeat could therefore craft an envelope naming any taskId and any ungated action and have it
// refused - and if refusal meant "fail that task", that is remote denial of remediation using a
// forged envelope. So a caller that wants to act on this sentinel must first prove the envelope
// verifies against the pinned server key. `errors.Is` is what lets the caller make that
// distinction at all; the safety lives in the caller's ordering, not here.
var ErrCommandActionNotAllowed = errors.New("command action is not allowed")

// CommandArtifactV1 is one downloadable artifact the server signed. A download
// URL that does not match a record here is never fetched.
type CommandArtifactV1 struct {
	Kind      string `json:"kind"`
	URL       string `json:"url"`
	SizeBytes int64  `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
	KeyID     string `json:"keyId"`
}

// CommandEnvelopeV1 is the only command representation the agent executes.
// TenantID is empty for a JSON null tenant; an empty string is not a legal VMR
// tenant id, so the mapping is unambiguous.
type CommandEnvelopeV1 struct {
	Version     int                    `json:"version"`
	TaskID      string                 `json:"taskId"`
	DeviceID    string                 `json:"deviceId"`
	TenantID    string                 `json:"tenantId"`
	Action      string                 `json:"action"`
	Params      map[string]interface{} `json:"params"`
	DryRun      bool                   `json:"dryRun"`
	Nonce       string                 `json:"nonce"`
	IssuedAt    string                 `json:"issuedAt"`
	ExpiresAt   string                 `json:"expiresAt"`
	Artifacts   []CommandArtifactV1    `json:"artifacts"`
	PayloadHash string                 `json:"payloadHash"`
	Signature   string                 `json:"signature"`
}

// commandEnvelopeVersion is the only envelope shape this build accepts.
const commandEnvelopeVersion = 1

// commandClockSkew is the tolerance applied to issuedAt when deciding whether a
// command is inside its issue window.
const commandClockSkew = 5 * time.Minute

// commandSignedFields is the canonical top-level order. Changing it changes
// every signature in the fleet.
var commandSignedFields = []string{
	"version", "taskId", "deviceId", "tenantId", "action",
	"params", "dryRun", "nonce", "issuedAt", "expiresAt", "artifacts",
}

// commandAllowedActions mirrors the producer allow-list. A command outside it
// never reaches the executor even with a valid signature.
var commandAllowedActions = map[string]bool{
	"patch_install": true, "pkg_update": true, "pip_update": true, "npm_update": true,
	"software_remove": true, "service_disable": true, "registry_set": true,
	"firewall_rule": true, "config_hardening": true, "script_run_sandboxed": true,
	"run_scan": true, "wua_update": true, "precheck": true, "postcheck": true,
	"rollback": true, "uninstall_agent": true, "self_update": true,
	"self_update_windows": true, "self_update_linux": true, "system_reboot": true,
	"snapshot_create": true, "posture_audit": true, "offline_pkg_install": true,
}

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
var signatureRe = regexp.MustCompile(`^ed25519:[A-Za-z0-9_-]{86}$`)
var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var artifactKindRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
var bareTokenRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,256}$`)

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

// jsonString renders a Go string exactly as JSON.stringify would: the same
// escape set, no HTML escaping, and invalid UTF-8 replaced rather than passed
// through (the producer's encoder already rejected such strings).
func jsonString(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("string is not valid UTF-8")
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				b.WriteString(`\u`)
				const hexDigits = "0123456789abcdef"
				b.WriteByte('0')
				b.WriteByte('0')
				b.WriteByte(hexDigits[(r>>4)&0xf])
				b.WriteByte(hexDigits[r&0xf])
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

// canonicalNumber renders a float64 exactly as ECMAScript Number::toString
// (and therefore JSON.stringify) does. TypeScript is the SIGNER and Go is the
// VERIFIER, so this function is the whole cross-language number contract: any
// divergence produces a command the agent can never execute, and it fails
// SILENTLY - the agent reports "payloadHash does not match the canonical bytes"
// and the operator never learns why.
//
// The previous implementation was FormatInt(int64(f)) for integral values and
// FormatFloat('g') otherwise, which was wrong in two independent ways:
//
//	1e20                -> -9223372036854775808  (int64 overflow: garbage)
//	1234567890123456789 -> 1234567890123456768    (float64 widened through int)
//	1e-6                -> 1e-06                 ('g' exponent, zero-padded)
//	1e-7                -> 1e-07                 (JS: 1e-7)
//
// The algorithm, straight from ECMA-262 21.1.3.22 (Number::toString), given the
// shortest round-tripping digits `s` (k of them) and n such that
// s x 10^(n-k) equals the value:
//
//	k <= n <= 21  -> s followed by n-k zeros          ("100000000000000000000")
//	0 <  n <= 21  -> s with a point after n digits    ("2.5")
//	-6 < n <= 0   -> "0." + (-n zeros) + s            ("0.000001")
//	otherwise, k == 1 -> s + "e" + sign + |n-1|       ("1e-7", "1e+21")
//	otherwise        -> s[0] + "." + s[1:] + "e" ...   ("1.5e-7")
//
// The shortest-digits step is the part that cannot be hand-rolled: strconv with
// precision -1 already applies the same round-trip rule ECMAScript specifies
// (and the same rule Ryu/Grisu use), so 'e' format gives us both the digits and
// the exponent. From there the switch-over logic is pure string assembly.
func canonicalNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite number has no JSON representation")
	}
	// JSON.stringify(-0) is "0". Go's exponent format renders -0 as "-0e+00",
	// so this is checked before the digit extraction, not after.
	if f == 0 {
		return "0", nil
	}

	negative := false
	if f < 0 {
		negative = true
		f = -f
	}

	// Shortest round-tripping digits and the decimal exponent.
	scientific := strconv.FormatFloat(f, 'e', -1, 64) // e.g. "1.5e-07"
	eIndex := strings.IndexByte(scientific, 'e')
	if eIndex < 0 {
		return "", fmt.Errorf("number %v has no exponent form", f)
	}
	exponent, err := strconv.Atoi(scientific[eIndex+1:])
	if err != nil {
		return "", fmt.Errorf("number %v has an unreadable exponent: %w", f, err)
	}
	digits := strings.Replace(scientific[:eIndex], ".", "", 1)

	// ECMA-262 step 8: n = e + 1, because s x 10^(n-k) is the value and
	// s x 10^e is what 'e' format printed.
	n := exponent + 1
	k := len(digits)

	var body string
	switch {
	case k <= n && n <= 21:
		// Integral, plain decimal: pad with trailing zeros.
		body = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		// Decimal point inside the digits.
		body = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		// Small magnitude: leading "0." plus padding zeros, never an exponent
		// (this is the case Go's 'g' format got wrong at 1e-6).
		body = "0." + strings.Repeat("0", -n) + digits
	default:
		// Exponent form. The exponent written is always n-1, and it is never
		// zero-padded ("1e-7", not Go's "1e-07").
		exp := n - 1
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		if k == 1 {
			body = digits + "e" + sign + strconv.Itoa(exp)
		} else {
			body = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(exp)
		}
	}
	if negative {
		return "-" + body, nil
	}
	return body, nil
}

// canonicalJSONValue renders a decoded JSON value in canonical form. Objects
// sort by key, arrays keep their order, and anything that cannot round-trip
// byte-for-byte is an error rather than a silently different serialization.
func canonicalJSONValue(v interface{}) (string, error) {
	switch t := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case string:
		return jsonString(t)
	case float64:
		return canonicalNumber(t)
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return "", fmt.Errorf("number is not representable: %w", err)
		}
		return canonicalNumber(f)
	case []interface{}:
		parts := make([]string, 0, len(t))
		for i, item := range t {
			s, err := canonicalJSONValue(item)
			if err != nil {
				return "", fmt.Errorf("[%d]: %w", i, err)
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			ks, err := jsonString(k)
			if err != nil {
				return "", err
			}
			vs, err := canonicalJSONValue(t[k])
			if err != nil {
				return "", fmt.Errorf(".%s: %w", k, err)
			}
			parts = append(parts, ks+":"+vs)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		return "", fmt.Errorf("unsupported JSON value %T", v)
	}
}

// canonicalEnvelopeBytes is the exact byte string the producer signs. It never
// includes payloadHash or signature: those are metadata about the bytes.
func canonicalEnvelopeBytes(env CommandEnvelopeV1) []byte {
	var b strings.Builder
	b.WriteString(`{"version":`)
	b.WriteString(strconv.Itoa(env.Version))
	b.WriteString(`,"taskId":`)
	b.WriteString(mustJSONString(env.TaskID))
	b.WriteString(`,"deviceId":`)
	b.WriteString(mustJSONString(env.DeviceID))
	b.WriteString(`,"tenantId":`)
	if env.TenantID == "" {
		b.WriteString("null")
	} else {
		b.WriteString(mustJSONString(env.TenantID))
	}
	b.WriteString(`,"action":`)
	b.WriteString(mustJSONString(env.Action))
	b.WriteString(`,"params":`)
	// A Go-constructed envelope may leave Params unset; the canonical form then
	// emits the empty object, which is what the producer sent for an empty
	// params body. A null params value is not a valid wire value (the decoder
	// requires the key), so this can never disagree with the server.
	if env.Params == nil {
		b.WriteString("{}")
	} else {
		b.WriteString(mustCanonical(env.Params))
	}
	b.WriteString(`,"dryRun":`)
	b.WriteString(strconv.FormatBool(env.DryRun))
	b.WriteString(`,"nonce":`)
	b.WriteString(mustJSONString(env.Nonce))
	b.WriteString(`,"issuedAt":`)
	b.WriteString(mustJSONString(env.IssuedAt))
	b.WriteString(`,"expiresAt":`)
	b.WriteString(mustJSONString(env.ExpiresAt))
	b.WriteString(`,"artifacts":`)
	b.WriteString(canonicalArtifacts(env.Artifacts))
	b.WriteString("}")
	return []byte(b.String())
}

func canonicalArtifacts(artifacts []CommandArtifactV1) string {
	if artifacts == nil {
		return "[]"
	}
	parts := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		parts = append(parts, "{"+
			`"keyId":`+mustJSONString(a.KeyID)+","+
			`"kind":`+mustJSONString(a.Kind)+","+
			`"sha256":`+mustJSONString(a.SHA256)+","+
			`"sizeBytes":`+strconv.FormatInt(a.SizeBytes, 10)+","+
			`"url":`+mustJSONString(a.URL)+
			"}")
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// canonicalWireEnvelopeBytes is what travels on the wire: the signed body plus
// the two non-self-referential metadata fields appended in a fixed order.
func canonicalWireEnvelopeBytes(env CommandEnvelopeV1) []byte {
	signed := string(canonicalEnvelopeBytes(env))
	return []byte(signed[:len(signed)-1] +
		`,"payloadHash":` + mustJSONString(env.PayloadHash) +
		`,"signature":` + mustJSONString(env.Signature) + "}")
}

func mustJSONString(s string) string {
	out, err := jsonString(s)
	if err != nil {
		return `""`
	}
	return out
}

func mustCanonical(v interface{}) string {
	out, err := canonicalJSONValue(v)
	if err != nil {
		return "null"
	}
	return out
}

// ---------------------------------------------------------------------------
// Strict wire decoding
// ---------------------------------------------------------------------------

// decodeCommandEnvelope decodes the wire form and refuses anything that is not
// exactly CommandEnvelopeV1: a legacy {id, action, params, payloadHash,
// signature} command, a duplicate key, an unknown field, or a wrong version.
// A mutating command therefore cannot arrive in an unsigned shape at all.
func decodeCommandEnvelope(raw []byte) (CommandEnvelopeV1, error) {
	var env CommandEnvelopeV1
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return env, fmt.Errorf("command envelope: unreadable: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return env, fmt.Errorf("command envelope: not an object")
	}
	seen := map[string]bool{}
	allowed := map[string]bool{
		"version": true, "taskId": true, "deviceId": true, "tenantId": true,
		"action": true, "params": true, "dryRun": true, "nonce": true,
		"issuedAt": true, "expiresAt": true, "artifacts": true,
		"payloadHash": true, "signature": true,
	}
	var params map[string]interface{}
	var artifacts []CommandArtifactV1
	version := 0
	var tenantID *string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return env, fmt.Errorf("command envelope: unreadable key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return env, fmt.Errorf("command envelope: non-string key")
		}
		if seen[key] {
			return env, fmt.Errorf("command envelope: duplicate key %q", key)
		}
		seen[key] = true
		if !allowed[key] {
			return env, fmt.Errorf("command envelope: unsupported field %q", key)
		}
		switch key {
		case "version":
			if err := dec.Decode(&version); err != nil {
				return env, err
			}
		case "taskId":
			if err := dec.Decode(&env.TaskID); err != nil {
				return env, err
			}
		case "deviceId":
			if err := dec.Decode(&env.DeviceID); err != nil {
				return env, err
			}
		case "tenantId":
			if err := dec.Decode(&tenantID); err != nil {
				return env, err
			}
		case "action":
			if err := dec.Decode(&env.Action); err != nil {
				return env, err
			}
		case "params":
			if err := dec.Decode(&params); err != nil {
				return env, err
			}
		case "dryRun":
			if err := dec.Decode(&env.DryRun); err != nil {
				return env, err
			}
		case "nonce":
			if err := dec.Decode(&env.Nonce); err != nil {
				return env, err
			}
		case "issuedAt":
			if err := dec.Decode(&env.IssuedAt); err != nil {
				return env, err
			}
		case "expiresAt":
			if err := dec.Decode(&env.ExpiresAt); err != nil {
				return env, err
			}
		case "artifacts":
			if err := decodeArtifacts(dec, &artifacts); err != nil {
				return env, err
			}
		case "payloadHash":
			if err := dec.Decode(&env.PayloadHash); err != nil {
				return env, err
			}
		case "signature":
			if err := dec.Decode(&env.Signature); err != nil {
				return env, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return env, fmt.Errorf("command envelope: unterminated object: %w", err)
	}
	for _, field := range commandSignedFields {
		if !seen[field] {
			return env, fmt.Errorf("command envelope: missing field %q", field)
		}
	}
	env.Version = version
	env.Params = params
	env.Artifacts = artifacts
	if tenantID != nil {
		env.TenantID = *tenantID
	}
	// Version and action are wire-shape gates, not just signature inputs: an
	// unknown version or an action outside the allow-list is refused here,
	// BEFORE any allow-list lookup, package download, posture-tool
	// provisioning, or executor dispatch.
	//
	// WHERE THIS SITS IS LOAD-BEARING, and it took a wrong measurement to establish it. This
	// gate runs AFTER the field loop above, not at `case "action"` inside it, so by the time it
	// fires `env.PayloadHash` and `env.Signature` have both been read off the wire and the
	// returned envelope carries the proof of its own origin. That is what lets the caller
	// decide whether the refusal is REPORTABLE (see ErrCommandActionNotAllowed) instead of
	// being able only to log it.
	//
	// It was once believed this gate fired early, before the signature was read - which would
	// have made a reportable refusal structurally impossible. That belief came from feeding
	// `canonicalEnvelopeBytes` (the SIGNED BODY, which by definition omits payloadHash and
	// signature) to the decoder instead of `canonicalWireEnvelopeBytes` (the wire form, which
	// appends them). The decoder reported an envelope with two empty proof fields, and the empty
	// fields were read as "the gate ran too early" rather than "the probe omitted them". A probe
	// that mis-constructs its input proves nothing about the code; the gate was always able to
	// return a verifiable envelope, and the actual defect was that no caller used it.
	if version != commandEnvelopeVersion {
		return env, fmt.Errorf("command envelope: unsupported version %d", version)
	}
	if !commandAllowedActions[strings.ToLower(strings.TrimSpace(env.Action))] {
		// Wrapped with %w rather than formatted, so `errors.Is` can tell THIS refusal apart from
		// a malformed envelope. The distinction is the whole point: one of them is the
		// platform's mistake and should be reported, the other is an attacker's noise and must
		// not be. `env` is returned populated so the caller can verify the signature before
		// acting - acting on the sentinel alone would be remote denial of remediation.
		return env, fmt.Errorf("command envelope: action %q: %w", env.Action, ErrCommandActionNotAllowed)
	}
	return env, nil
}

// decodeArtifacts reads the artifact array strictly: an unknown sub-field, a
// duplicate sub-key, or a missing one is refused, so the canonical re-render
// below cannot silently drop what the producer signed.
func decodeArtifacts(dec *json.Decoder, out *[]CommandArtifactV1) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return fmt.Errorf("command envelope: artifacts is not an array")
	}
	for dec.More() {
		start, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := start.(json.Delim); !ok || delim != '{' {
			return fmt.Errorf("command envelope: artifact is not an object")
		}
		seen := map[string]bool{}
		var artifact CommandArtifactV1
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("command envelope: artifact key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("command envelope: duplicate artifact key %q", key)
			}
			seen[key] = true
			switch key {
			case "kind":
				if err := dec.Decode(&artifact.Kind); err != nil {
					return err
				}
			case "url":
				if err := dec.Decode(&artifact.URL); err != nil {
					return err
				}
			case "sizeBytes":
				if err := dec.Decode(&artifact.SizeBytes); err != nil {
					return err
				}
			case "sha256":
				if err := dec.Decode(&artifact.SHA256); err != nil {
					return err
				}
			case "keyId":
				if err := dec.Decode(&artifact.KeyID); err != nil {
					return err
				}
			default:
				return fmt.Errorf("command envelope: unsupported artifact field %q", key)
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		for _, required := range []string{"kind", "url", "sizeBytes", "sha256", "keyId"} {
			if !seen[required] {
				return fmt.Errorf("command envelope: artifact missing field %q", required)
			}
		}
		*out = append(*out, artifact)
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

// parseCommandInstant parses the RFC3339 instant the server stamped.
func parseCommandInstant(value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, fmt.Errorf("command envelope: empty timestamp")
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("command envelope: bad timestamp %q", value)
	}
	return t.UTC(), nil
}

// validateCommandEnvelopeShape refuses an envelope whose fields cannot be
// executed, independent of the signature.
func validateCommandEnvelopeShape(env CommandEnvelopeV1) error {
	if err := validateCommandEnvelopeFields(env); err != nil {
		return err
	}
	return validateCommandEnvelopeAction(env)
}

// validateCommandEnvelopeFields is validateCommandEnvelopeShape WITHOUT the action gate.
//
// It exists so that `proveServerSignedCommand` can establish that an envelope really is the
// server's without the gate getting in the way - the gate rejects precisely the commands whose
// refusal we need to report, so a verifier that includes it can never succeed and the whole
// reporting path would be dead code. The rules are NOT restated: both this and
// validateCommandEnvelopeShape are the same function body, split so the gate is the only
// difference. A second copy of these checks would be exactly the drift this repository keeps
// paying for.
func validateCommandEnvelopeFields(env CommandEnvelopeV1) error {
	if env.Version != commandEnvelopeVersion {
		return fmt.Errorf("command envelope: unsupported version %d", env.Version)
	}
	if !bareTokenRe.MatchString(env.TaskID) {
		return fmt.Errorf("command envelope: invalid taskId")
	}
	if !bareTokenRe.MatchString(env.DeviceID) {
		return fmt.Errorf("command envelope: invalid deviceId")
	}
	if env.TenantID != "" && !bareTokenRe.MatchString(env.TenantID) {
		return fmt.Errorf("command envelope: invalid tenantId")
	}
	if !bareTokenRe.MatchString(env.Nonce) {
		return fmt.Errorf("command envelope: invalid nonce")
	}
	if env.Params == nil {
		// Allowed: a Go-constructed envelope with no params canonicalizes to {}.
		return nil
	}
	if len(env.Artifacts) > 32 {
		return fmt.Errorf("command envelope: too many artifacts")
	}
	issuedAt, err := parseCommandInstant(env.IssuedAt)
	if err != nil {
		return err
	}
	expiresAt, err := parseCommandInstant(env.ExpiresAt)
	if err != nil {
		return err
	}
	if !expiresAt.After(issuedAt) {
		return fmt.Errorf("command envelope: expiresAt must be after issuedAt")
	}
	for i, a := range env.Artifacts {
		if !artifactKindRe.MatchString(a.Kind) {
			return fmt.Errorf("command envelope: artifact %d has an invalid kind", i)
		}
		if !strings.HasPrefix(a.URL, "http://") && !strings.HasPrefix(a.URL, "https://") {
			return fmt.Errorf("command envelope: artifact %d url must be http(s)", i)
		}
		if len(a.URL) > 2048 {
			return fmt.Errorf("command envelope: artifact %d url is too long", i)
		}
		if a.SizeBytes < 0 {
			return fmt.Errorf("command envelope: artifact %d sizeBytes must be non-negative", i)
		}
		if !sha256HexRe.MatchString(a.SHA256) {
			return fmt.Errorf("command envelope: artifact %d sha256 is malformed", i)
		}
		// An EMPTY keyId is accepted here (the producer may not attribute the
		// record) but a malformed non-empty one is not. The DOWNLOAD gate in
		// packages.go is stricter: it requires a real key id, so an unattributed
		// artifact can never be fetched.
		if a.KeyID != "" && !keyIDRe.MatchString(a.KeyID) {
			return fmt.Errorf("command envelope: artifact %d keyId is invalid", i)
		}
	}
	if !sha256HexRe.MatchString(env.PayloadHash) {
		return fmt.Errorf("command envelope: payloadHash is malformed")
	}
	if !signatureRe.MatchString(env.Signature) {
		return fmt.Errorf("command envelope: signature is malformed")
	}
	return nil
}

// verifyCommandEnvelope recomputes the canonical bytes, compares the payload
// hash, and verifies the Ed25519 signature. It does NOT look at the wall clock:
// a persisted envelope stays auditable forever. Execution-time freshness is
// verifyCommandEnvelopeAt.
func verifyCommandEnvelope(env CommandEnvelopeV1, serverPublicKey ed25519.PublicKey) error {
	return verifyCommandEnvelopeAt(env, serverPublicKey, time.Time{})
}

// verifyCommandEnvelopeAt is the acceptance gate: shape, canonical payload
// hash, signature, and - when now is set - the issue window. Callers must run
// this BEFORE an allow-list lookup, a package download, posture-tool
// provisioning, or executor dispatch.
// validateCommandEnvelopeAction is the action gate on its own, and the ONLY thing
// validateCommandEnvelopeFields deliberately leaves out.
func validateCommandEnvelopeAction(env CommandEnvelopeV1) error {
	if !commandAllowedActions[strings.ToLower(strings.TrimSpace(env.Action))] {
		return fmt.Errorf("command envelope: action %q: %w", env.Action, ErrCommandActionNotAllowed)
	}
	return nil
}

// proveServerSignedCommand answers exactly one question: is this envelope one the SERVER signed?
//
// It is verifyCommandEnvelopeAt minus the action gate, and the subtraction is the point rather
// than a convenience. A command naming an action this build refuses cannot pass
// verifyCommandEnvelopeAt, because that function ends up calling the same gate - so using it to
// justify reporting such a refusal would guarantee the report never happens, and the stranded task
// would stay stranded while the code claimed to handle it.
//
// What it still checks, and all of it matters: the field shape, that the payloadHash matches the
// canonical bytes, that the Ed25519 signature verifies against the PINNED server key, and that the
// issue window contains `now`. Ed25519 is unforgeable, so a success here means the platform issued
// this command - which is the only property that makes it safe to fail a task because of it. A
// forged envelope fails at the signature and the caller reports nothing.
func proveServerSignedCommand(env CommandEnvelopeV1, serverPublicKey ed25519.PublicKey, now time.Time) error {
	if err := validateCommandEnvelopeFields(env); err != nil {
		return err
	}
	body := canonicalEnvelopeBytes(env)
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != env.PayloadHash {
		return fmt.Errorf("command envelope: payloadHash does not match the canonical bytes")
	}
	if len(serverPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("command envelope: server public key is not a 32-byte Ed25519 key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(env.Signature, "ed25519:"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("command envelope: signature is not a 64-byte Ed25519 signature")
	}
	if !ed25519.Verify(serverPublicKey, body, sig) {
		return fmt.Errorf("command envelope: Ed25519 signature is invalid")
	}
	if !now.IsZero() {
		issuedAt, err := parseCommandInstant(env.IssuedAt)
		if err != nil {
			return err
		}
		expiresAt, err := parseCommandInstant(env.ExpiresAt)
		if err != nil {
			return err
		}
		now = now.UTC()
		if issuedAt.After(now.Add(commandClockSkew)) {
			return fmt.Errorf("command envelope: issuedAt is in the future")
		}
		if !expiresAt.After(now) {
			return fmt.Errorf("command envelope: the command has expired")
		}
	}
	return nil
}

func verifyCommandEnvelopeAt(env CommandEnvelopeV1, serverPublicKey ed25519.PublicKey, now time.Time) error {
	if err := validateCommandEnvelopeShape(env); err != nil {
		return err
	}
	body := canonicalEnvelopeBytes(env)
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != env.PayloadHash {
		return fmt.Errorf("command envelope: payloadHash does not match the canonical bytes")
	}
	if len(serverPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("command envelope: server public key is not a 32-byte Ed25519 key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(env.Signature, "ed25519:"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("command envelope: signature is not a 64-byte Ed25519 signature")
	}
	if !ed25519.Verify(serverPublicKey, body, sig) {
		return fmt.Errorf("command envelope: Ed25519 signature is invalid")
	}
	if !now.IsZero() {
		issuedAt, err := parseCommandInstant(env.IssuedAt)
		if err != nil {
			return err
		}
		expiresAt, err := parseCommandInstant(env.ExpiresAt)
		if err != nil {
			return err
		}
		now = now.UTC()
		if issuedAt.After(now.Add(commandClockSkew)) {
			return fmt.Errorf("command envelope: not yet issued")
		}
		if !expiresAt.After(now) {
			return fmt.Errorf("command envelope: expired")
		}
	}
	return nil
}
