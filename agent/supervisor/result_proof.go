// AG-003 - the device-held result key and the command-bound result proof.
//
// The agent has always been able to REPORT that a command finished. Before this
// file it could not PROVE it: the server accepted a bare `attestationSig`
// string, and when the agent sent none the server signed the evidence itself.
// So a caller who could post a result could also manufacture its proof.
//
// The fix is a key the DEVICE generates and keeps:
//
//	enroll:  ed25519.GenerateKey -> sign the enrollment challenge ->
//	         send {resultKeyId, resultPublicKeyB64, resultKeyProof} ->
//	         persist result.key + fingerprint as part of the identity set
//	report:  sign the canonical result bytes for the delivery it is answering ->
//	         send {nonce, resultProof} with the result
//	verify:  the server checks that signature against the stored public half and
//	         consumes the command nonce exactly once
//
// The canonical bytes are a domain-separated LF-terminated ASCII field list -
// NOT JSON - so the Go and TypeScript implementations cannot disagree about
// escaping or a trailing newline. The shared statement of the contract is
// shared/result-proof.ts; the server mirror is backend/src/lib/result-proof.ts.
// The published cross-language vector in result_attestation_test.go is the
// independent check that all three agree.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ResultProofV1 is the terminal outcome of one command delivery, as the device
// signs it. TenantID and KernelState are empty when absent; RawExitCode is an
// integer because the wire has no null number (the canonical bytes normalise an
// absent raw exit code to 0 - see canonicalResultProofBytes).
type ResultProofV1 struct {
	TaskID         string `json:"taskId"`
	DeviceID       string `json:"deviceId"`
	TenantID       string `json:"tenantId"`
	Action         string `json:"action"`
	Nonce          string `json:"nonce"`
	ResultKind     string `json:"resultKind"`
	Simulated      bool   `json:"simulated"`
	KernelState    string `json:"kernelState"`
	ExitCode       int    `json:"exitCode"`
	RawExitCode    int    `json:"rawExitCode"`
	RebootRequired bool   `json:"rebootRequired"`
	CompletedAt    string `json:"completedAt"`
	Signature      string `json:"signature"`
}

// ResultProofV2 keeps V1 intact and binds structured candidate telemetry.
type ResultProofV2 struct {
	Version          int    `json:"version"`
	TaskID           string `json:"taskId"`
	DeviceID         string `json:"deviceId"`
	TenantID         string `json:"tenantId"`
	Action           string `json:"action"`
	Nonce            string `json:"nonce"`
	ResultKind       string `json:"resultKind"`
	Simulated        bool   `json:"simulated"`
	KernelState      string `json:"kernelState"`
	ExitCode         int    `json:"exitCode"`
	RawExitCode      int    `json:"rawExitCode"`
	RebootRequired   bool   `json:"rebootRequired"`
	CompletedAt      string `json:"completedAt"`
	PkgPreflightHash string `json:"pkgPreflightHash"`
	Signature        string `json:"signature"`
}

// The terminal result kinds, mirroring the server's closed vocabulary.
const (
	ResultKindExecution = "execution"
	ResultKindDryRun    = "dry_run"
)

// What the device knew about the RUNNING kernel when it purged. `unknown` is a
// real reportable state - and the reason the server refuses an unknown-kernel
// purge success instead of recording a fix that may have removed the kernel.
const (
	KernelStateNotRunning = "not-running"
	KernelStateRunning    = "running"
	KernelStateUnknown    = "unknown"
	KernelStateRefused    = "refused"
)

// resultProofDomain separates these bytes from every other signed structure
// this agent handles (command envelopes, bootstrap manifests): a signature over
// this domain can never be replayed as a signature over another.
const resultProofDomain = "vmr-result-proof-v1"

// enrollmentResultKeyPrefix is the proof-of-possession message prefix an
// enrolling device signs before the server will trust its result key.
const enrollmentResultKeyPrefix = "enroll-result-key-v1"

// resultProofSignaturePrefix marks an Ed25519 signature on the wire.
const resultProofSignaturePrefix = "ed25519:"

// resultKeyFile / resultKeyFingerprintFile are the device-side halves of the
// identity set. The fingerprint is DERIVED from the key; it is persisted only
// so an operator can read it, and loadResultIdentity refuses a stored value
// that disagrees with the key it sits next to.
const (
	resultKeyFile            = "result.key"
	resultKeyFingerprintFile = "result_key_fingerprint"
)

// ErrNoResultKey is returned when the device holds no result key. The caller
// must fail closed: without a key this device cannot report a SUCCESS, only a
// failure (which the server accepts unsigned because it fixes nothing).
var ErrNoResultKey = errors.New("agent: no enrolled result key")

// resultProofFieldValue renders one signed field. Absent string values are the
// empty string; the absent raw exit code normalises to 0 so both languages
// produce identical bytes for the same logical result.
func resultProofFieldValue(field string, value string) string {
	if field == "rawExitCode" && value == "" {
		return "0"
	}
	return value
}

// canonicalResultProofBytes is the exact byte sequence a device signs and the
// server re-derives. `nonce` is passed separately on purpose: it is the
// authoritative delivery nonce, so a proof minted for one delivery cannot be
// re-pointed at another by editing the struct.
func canonicalResultProofBytes(proof ResultProofV1, nonce string) []byte {
	fields := []struct {
		name  string
		value string
	}{
		{"taskId", proof.TaskID},
		{"deviceId", proof.DeviceID},
		{"tenantId", proof.TenantID},
		{"action", proof.Action},
		{"nonce", nonce},
		{"resultKind", proof.ResultKind},
		{"simulated", strconv.FormatBool(proof.Simulated)},
		{"kernelState", proof.KernelState},
		{"exitCode", strconv.Itoa(proof.ExitCode)},
		{"rawExitCode", strconv.Itoa(proof.RawExitCode)},
		{"rebootRequired", strconv.FormatBool(proof.RebootRequired)},
		{"completedAt", proof.CompletedAt},
	}
	var b strings.Builder
	b.WriteString(resultProofDomain)
	b.WriteString("\n")
	for _, f := range fields {
		b.WriteString(f.name)
		b.WriteString("=")
		b.WriteString(resultProofFieldValue(f.name, f.value))
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// resultProofInstant formats an instant the way the contract requires: UTC with
// exactly millisecond precision, so the string never varies in width.
func resultProofInstant(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// signResultProof signs a result body for ONE delivery and returns the proof
// with its signature attached. It never rewrites the claimed nonce: a body
// whose Nonce disagrees with the delivery it is signed for must fail
// verification, not be quietly corrected into a valid proof.
func signResultProof(result ResultProofV1, nonce string, key ed25519.PrivateKey) ResultProofV1 {
	if len(key) != ed25519.PrivateKeySize {
		return result
	}
	sig := ed25519.Sign(key, canonicalResultProofBytes(result, nonce))
	result.Signature = resultProofSignaturePrefix + base64.RawURLEncoding.EncodeToString(sig)
	return result
}

// verifyResultProof checks a proof against the AUTHORITATIVE command it claims
// to answer: identity first (so a refusal has an honest reason), then the
// signature over bytes that already carry the authoritative nonce.
func verifyResultProof(proof ResultProofV1, command CommandEnvelopeV1, publicKey ed25519.PublicKey) error {
	if proof.TaskID != command.TaskID {
		return fmt.Errorf("result proof: task %q does not match command %q", proof.TaskID, command.TaskID)
	}
	if proof.DeviceID != command.DeviceID {
		return fmt.Errorf("result proof: device %q does not match command %q", proof.DeviceID, command.DeviceID)
	}
	if proof.TenantID != command.TenantID {
		return fmt.Errorf("result proof: tenant %q does not match command %q", proof.TenantID, command.TenantID)
	}
	if proof.Action != command.Action {
		return fmt.Errorf("result proof: action %q does not match command %q", proof.Action, command.Action)
	}
	if proof.Nonce != command.Nonce {
		return fmt.Errorf("result proof: nonce does not match the command delivery")
	}
	if !strings.HasPrefix(proof.Signature, resultProofSignaturePrefix) {
		return fmt.Errorf("result proof: signature is not an Ed25519 result signature")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("result proof: verify key is not a 32-byte Ed25519 public key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(proof.Signature, resultProofSignaturePrefix))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("result proof: signature is not a 64-byte Ed25519 signature")
	}
	if !ed25519.Verify(publicKey, canonicalResultProofBytes(proof, command.Nonce), raw) {
		return fmt.Errorf("result proof: signature does not verify against the enrolled result key")
	}
	return nil
}

// --- V2: structured candidate facts are bound to the result proof ------------

const resultProofV2Domain = "vmr-result-proof-v2"

func canonicalProofJSONString(value string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(value)
	encoded := strings.TrimSuffix(b.String(), "\n")
	// encoding/json always escapes U+2028/U+2029 for JavaScript safety, while
	// JSON.stringify (the TypeScript side) emits them literally. Walk escapes
	// rather than ReplaceAll so a literal "\\u2028" remains an escaped
	// backslash and is not confused with the separator escape.
	var out strings.Builder
	for i := 0; i < len(encoded); {
		if encoded[i] != '\\' {
			out.WriteByte(encoded[i])
			i++
			continue
		}
		if i+6 <= len(encoded) && encoded[i+1] == 'u' {
			switch encoded[i+2 : i+6] {
			case "2028":
				out.WriteRune('\u2028')
				i += 6
				continue
			case "2029":
				out.WriteRune('\u2029')
				i += 6
				continue
			}
		}
		// Copy a complete escape pair. In particular, copy "\\" as a unit so
		// the second backslash cannot start a false separator escape.
		if i+1 < len(encoded) {
			out.WriteByte(encoded[i])
			out.WriteByte(encoded[i+1])
			i += 2
			continue
		}
		out.WriteByte(encoded[i])
		i++
	}
	return out.String()
}

func canonicalPkgPreflightValue(value interface{}) (string, error) {
	switch v := value.(type) {
	case nil:
		return "null", nil
	case string:
		return canonicalProofJSONString(v), nil
	case bool:
		return strconv.FormatBool(v), nil
	case int:
		return strconv.Itoa(v), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || math.Abs(v) > 9007199254740991 {
			return "", fmt.Errorf("pkgPreflight number is not a safe integer")
		}
		if v == 0 {
			return "0", nil
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case []interface{}:
		parts := make([]string, len(v))
		for i, entry := range v {
			encoded, err := canonicalPkgPreflightValue(entry)
			if err != nil {
				return "", err
			}
			parts[i] = encoded
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]interface{}:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, key := range keys {
			encoded, err := canonicalPkgPreflightValue(v[key])
			if err != nil {
				return "", err
			}
			parts[i] = canonicalProofJSONString(key) + ":" + encoded
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		return "", fmt.Errorf("pkgPreflight contains unsupported value %T", value)
	}
}

func pkgPreflightHashForPayload(payload map[string]interface{}) (string, error) {
	value, present := payload["pkgPreflight"]
	if !present || value == nil {
		return "", nil
	}
	canonical, err := canonicalPkgPreflightValue(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}

func canonicalResultProofV2Bytes(proof ResultProofV2, nonce string) []byte {
	fields := []struct {
		name  string
		value string
	}{
		{"taskId", proof.TaskID},
		{"deviceId", proof.DeviceID},
		{"tenantId", proof.TenantID},
		{"action", proof.Action},
		{"nonce", nonce},
		{"resultKind", proof.ResultKind},
		{"simulated", strconv.FormatBool(proof.Simulated)},
		{"kernelState", proof.KernelState},
		{"exitCode", strconv.Itoa(proof.ExitCode)},
		{"rawExitCode", strconv.Itoa(proof.RawExitCode)},
		{"rebootRequired", strconv.FormatBool(proof.RebootRequired)},
		{"completedAt", proof.CompletedAt},
		{"pkgPreflightHash", proof.PkgPreflightHash},
	}
	var b strings.Builder
	b.WriteString(resultProofV2Domain)
	b.WriteString("\n")
	for _, f := range fields {
		b.WriteString(f.name)
		b.WriteString("=")
		b.WriteString(resultProofFieldValue(f.name, f.value))
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func signResultProofV2(result ResultProofV2, nonce string, key ed25519.PrivateKey) ResultProofV2 {
	if len(key) != ed25519.PrivateKeySize {
		return result
	}
	sig := ed25519.Sign(key, canonicalResultProofV2Bytes(result, nonce))
	result.Version = 2
	result.Signature = resultProofSignaturePrefix + base64.RawURLEncoding.EncodeToString(sig)
	return result
}

func verifyResultProofV2(proof ResultProofV2, command CommandEnvelopeV1, publicKey ed25519.PublicKey) error {
	if proof.Version != 2 {
		return fmt.Errorf("result proof: unsupported v2 version %d", proof.Version)
	}
	if proof.TaskID != command.TaskID || proof.DeviceID != command.DeviceID || proof.TenantID != command.TenantID || proof.Action != command.Action || proof.Nonce != command.Nonce {
		return fmt.Errorf("result proof: v2 identity does not match command")
	}
	if len(proof.PkgPreflightHash) != 0 && (len(proof.PkgPreflightHash) != 64 || strings.ToLower(proof.PkgPreflightHash) != proof.PkgPreflightHash) {
		return fmt.Errorf("result proof: pkgPreflightHash is not a lowercase SHA-256 digest")
	}
	if !strings.HasPrefix(proof.Signature, resultProofSignaturePrefix) || len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("result proof: invalid v2 signature or key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(proof.Signature, resultProofSignaturePrefix))
	if err != nil || len(raw) != ed25519.SignatureSize || !ed25519.Verify(publicKey, canonicalResultProofV2Bytes(proof, command.Nonce), raw) {
		return fmt.Errorf("result proof: v2 signature does not verify")
	}
	return nil
}

// --- enrollment proof of possession ----------------------------------------

// enrollmentResultKeyProofText is the exact message an enrolling device signs.
// It binds the server-issued challenge, the device, and the tenant, so a
// captured enrollment request cannot be replayed against either.
func enrollmentResultKeyProofText(challenge, deviceID, tenantID string) string {
	return enrollmentResultKeyPrefix + "|" + challenge + "|" + deviceID + "|" + tenantID
}

// signEnrollmentResultKeyProof proves possession of the result key at
// enrollment time. The private key never leaves the device.
func signEnrollmentResultKeyProof(challenge, deviceID, tenantID string, key ed25519.PrivateKey) string {
	sig := ed25519.Sign(key, []byte(enrollmentResultKeyProofText(challenge, deviceID, tenantID)))
	return base64.RawURLEncoding.EncodeToString(sig)
}

// verifyEnrollmentResultKeyProof is the agent-side mirror of the server check,
// used to self-test a generated pair before it is sent (a device that cannot
// verify its own proof will not be able to prove anything later).
func verifyEnrollmentResultKeyProof(challenge, deviceID, tenantID, proofB64 string, publicKey ed25519.PublicKey) error {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(proofB64))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("agent: enrollment result-key proof is not a 64-byte Ed25519 signature")
	}
	if !ed25519.Verify(publicKey, []byte(enrollmentResultKeyProofText(challenge, deviceID, tenantID)), raw) {
		return fmt.Errorf("agent: enrollment result-key proof does not verify")
	}
	return nil
}

// resultKeyFingerprintHex is the same derivation the server persists: sha256
// over the RAW 32 public-key bytes, not over their base64 text.
func resultKeyFingerprintHex(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}

// resultKeyID is the stable, schema-legal identifier of a result key. It is
// derived from the key itself so a device cannot claim one id for two keys.
func resultKeyID(publicKey ed25519.PublicKey) string {
	return "rk-" + resultKeyFingerprintHex(publicKey)[:16]
}

// resultKeyBase64 is the base64url form the enrollment request carries.
func resultKeyBase64(publicKey ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(publicKey)
}

// loadResultIdentity returns the device's result key, generating and persisting
// a fresh pair when none is stored. `reused` distinguishes an already-enrolled
// key (never rewritten) from a fresh one, mirroring loadOrGenerateDeviceKey.
func loadResultIdentity(dataDir string) (ed25519.PrivateKey, ed25519.PublicKey, bool, error) {
	if b, err := os.ReadFile(filepath.Join(dataDir, resultKeyFile)); err == nil {
		seed, decErr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(b)))
		if decErr != nil || len(seed) != ed25519.SeedSize {
			return nil, nil, false, fmt.Errorf("agent: stored result key is not a 32-byte Ed25519 seed")
		}
		key := ed25519.NewKeyFromSeed(seed)
		publicKey := key.Public().(ed25519.PublicKey)
		// A stored fingerprint that disagrees with the key beside it means the
		// identity set was tampered with or half-written: refuse rather than
		// enroll a key the operator cannot identify.
		if stored, readErr := os.ReadFile(filepath.Join(dataDir, resultKeyFingerprintFile)); readErr == nil {
			if strings.TrimSpace(string(stored)) != resultKeyFingerprintHex(publicKey) {
				return nil, nil, false, fmt.Errorf("agent: stored result-key fingerprint does not match the stored key")
			}
		}
		return key, publicKey, true, nil
	}
	publicKey, privateKey, genErr := ed25519.GenerateKey(nil)
	if genErr != nil {
		return nil, nil, false, fmt.Errorf("agent: result keygen failed: %w", genErr)
	}
	return privateKey, publicKey, false, nil
}

// resultIdentityFiles is the device-side identity set a fresh enrollment
// persists: the private seed and its derived fingerprint. Both are written in
// the same atomic set as the cert and the device key, so a device is never
// half-identified.
func resultIdentityFiles(privateKey ed25519.PrivateKey, publicKey ed25519.PublicKey) map[string][]byte {
	return map[string][]byte{
		resultKeyFile:            []byte(base64.RawURLEncoding.EncodeToString(privateKey.Seed())),
		resultKeyFingerprintFile: []byte(resultKeyFingerprintHex(publicKey) + "\n"),
	}
}
