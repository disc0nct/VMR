package main

// I1 regression: canonicalNumber must be byte-identical to ECMAScript
// Number::toString, because TypeScript is the SIGNER (JSON.stringify) and Go is
// the VERIFIER. Any divergence makes a command the agent can never execute - a
// permanent silent per-command denial of service for any operator-supplied
// number outside the trivially-integral range.
//
// Measured divergences this table pins (all confirmed against Node 24 / V8 and
// Go 1.27 before the fix):
//
//	1e20                 JS=100000000000000000000  GO=-9223372036854775808  <- int64 overflow, garbage
//	1234567890123456789  JS=1234567890123456800    GO=1234567890123456768
//	1e-6                 JS=0.000001               GO=1e-06
//	1e-7                 JS=1e-7                   GO=1e-07
//	1.5e-7               JS=1.5e-7                 GO=1.5e-07
//
// The old implementation was `strconv.FormatInt(int64(f), 10)` for integral
// values and `strconv.FormatFloat(f, 'g', -1, 64)` otherwise. The first
// overflows int64 above ~9.2e18; the second uses Go's 'g' exponent form, which
// differs from ECMAScript's switch-over points (decimal down to 1e-6, exponent
// below that; plain decimal up to 1e21) and zero-pads the exponent.
//
// The EXPECTED column is ECMAScript Number::toString verbatim, not this
// implementation's output: that is the whole point of the test.

import (
	"math"
	"strconv"
	"testing"
)

// The expected values are produced by V8. Where an expression needs runtime
// (rather than compile-time constant) float64 arithmetic it is written with an
// explicit conversion, because Go folds untyped constant arithmetic exactly -
// `0.1 + 0.2` would compile to 0.3 and silently stop testing anything.
var (
	oneTenth   = 0.1
	oneFifth   = 0.2
	oneThird   = float64(1) / 3
	subnormal  = math.SmallestNonzeroFloat64
	twoPow52   = float64(1 << 52)
	twoPow53   = float64(1 << 53)
	nineTenths = 0.9
)

type canonicalNumberCase struct {
	name string
	in   float64
	want string // ECMAScript Number::toString / JSON.stringify
}

var canonicalNumberCases = []canonicalNumberCase{
	// The measured divergences.
	{"1e20", 1e20, "100000000000000000000"},
	{"1234567890123456789", 1234567890123456789, "1234567890123456800"},
	{"1e-6", 1e-6, "0.000001"},
	{"1e-7", 1e-7, "1e-7"},
	{"1.5e-7", 1.5e-7, "1.5e-7"},
	{"0.1 + 0.2", oneTenth + oneFifth, "0.30000000000000004"},

	// Values that already agreed, pinned so a rewrite cannot break them.
	{"zero", 0, "0"},
	{"negative zero", math.Copysign(0, -1), "0"},
	{"one", 1, "1"},
	{"negative one", -1, "-1"},
	{"42", 42, "42"},
	{"0.1", oneTenth, "0.1"},
	{"-0.1", -oneTenth, "-0.1"},
	{"0.5", 0.5, "0.5"},
	{"0.9", nineTenths, "0.9"},
	{"one third", oneThird, "0.3333333333333333"},
	{"2.5", 2.5, "2.5"},
	{"1000000", 1000000, "1000000"},
	{"300000", 300000, "300000"},

	// The decimal/exponent switch-over is at 1e-6, decimal on the inclusive side.
	{"1e-5", 1e-5, "0.00001"},
	{"1e-8", 1e-8, "1e-8"},
	{"1.5e-8", 1.5e-8, "1.5e-8"},
	{"1.234e-6", 1.234e-6, "0.000001234"},
	{"1.234e-7", 1.234e-7, "1.234e-7"},
	{"1.0000001e-6", 1.0000001e-6, "0.0000010000001"},
	{"9.999999e-7", 9.999999e-7, "9.999999e-7"},

	// The plain-decimal range ends at 1e21, exclusive.
	{"1e21", 1e21, "1e+21"},
	{"1.5e21", 1.5e21, "1.5e+21"},
	{"123456789012345678901", 123456789012345678901, "123456789012345680000"},
	{"-1e21", -1e21, "-1e+21"},
	{"-1e20", -1e20, "-100000000000000000000"},
	{"-1e-7", -1e-7, "-1e-7"},
	{"-1e-6", -1e-6, "-0.000001"},

	// Representable extremes.
	{"smallest subnormal", subnormal, "5e-324"},
	{"three subnormals", 3 * subnormal, "1.5e-323"},
	{"nine subnormals", 9 * subnormal, "4.4e-323"},
	{"smallest normal", subnormal * twoPow52, "2.2250738585072014e-308"},
	{"largest float64", math.MaxFloat64, "1.7976931348623157e+308"},
	{"2^53", twoPow53, "9007199254740992"},
	{"2^53 plus one", twoPow53 + 1, "9007199254740992"},
	{"8.98846567431158e307", 8.98846567431158e307, "8.98846567431158e+307"},
	{"math.Pi", math.Pi, "3.141592653589793"},

	// Operator-plausible values that must never be corrupted.
	{"port 443", 443, "443"},
	{"percent 87.5", 87.5, "87.5"},
	{"cvss 9.8", 9.8, "9.8"},
	{"epss 0.00042", 0.00042, "0.00042"},
	{"epss tiny 0.0000042", 0.0000042, "0.0000042"},
	{"epss sub-boundary 4.2e-7", 4.2e-7, "4.2e-7"},
}

func TestCanonicalNumberMatchesEcmaScriptToString(t *testing.T) {
	for _, tc := range canonicalNumberCases {
		got, err := canonicalNumber(tc.in)
		if err != nil {
			t.Fatalf("%s: canonicalNumber(%v) errored: %v", tc.name, tc.in, err)
		}
		if got != tc.want {
			t.Errorf("%s: canonicalNumber(%v) = %q, ECMAScript Number::toString = %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestCanonicalNumberRefusesNonFinite(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if out, err := canonicalNumber(f); err == nil {
			t.Errorf("canonicalNumber(%v) = %q, want an error: NaN/Inf have no JSON representation", f, out)
		}
	}
}

// The round-trip property the implementation must keep: parsing the rendered
// text back must give the same float64. Without it, a "close enough" rendering
// silently changes the signed command's meaning.
func TestCanonicalNumberRoundTrips(t *testing.T) {
	for _, tc := range canonicalNumberCases {
		text, err := canonicalNumber(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		back, parseErr := strconv.ParseFloat(text, 64)
		if parseErr != nil {
			t.Fatalf("%s: produced unparseable %q: %v", tc.name, text, parseErr)
		}
		if back != tc.in {
			t.Errorf("%s: %q parsed back as %v, want %v", tc.name, text, back, tc.in)
		}
	}
}

// The end-to-end consequence: a params blob carrying any of the measured
// divergences must canonicalize to the bytes the TypeScript signer produced, so
// the payloadHash the server signed is the one the agent recomputes.
func TestDivergentParamsProduceTheSameCanonicalBytesOnBothSides(t *testing.T) {
	cases := []struct {
		name   string
		params map[string]interface{}
		want   string
	}{
		{"large integral", map[string]interface{}{"threshold": 1e20}, `{"threshold":100000000000000000000}`},
		{"19 significant digits", map[string]interface{}{"threshold": float64(1234567890123456789)}, `{"threshold":1234567890123456800}`},
		{"decimal/exponent boundary", map[string]interface{}{"threshold": 1e-6}, `{"threshold":0.000001}`},
		{"below the boundary", map[string]interface{}{"threshold": 1e-7}, `{"threshold":1e-7}`},
		{"multi-digit below the boundary", map[string]interface{}{"threshold": 1.5e-7}, `{"threshold":1.5e-7}`},
		{"negative large integral", map[string]interface{}{"threshold": -1e20}, `{"threshold":-100000000000000000000}`},
		{"smallest subnormal", map[string]interface{}{"threshold": subnormal}, `{"threshold":5e-324}`},
		{"negative zero", map[string]interface{}{"threshold": math.Copysign(0, -1)}, `{"threshold":0}`},
		{"nested", map[string]interface{}{"a": []interface{}{1e20, 1e-7}}, `{"a":[100000000000000000000,1e-7]}`},
		{"sorted keys with a number", map[string]interface{}{"b": 1e-7, "a": 1e20}, `{"a":100000000000000000000,"b":1e-7}`},
	}
	for _, tc := range cases {
		got, err := canonicalJSONValue(tc.params)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: canonical bytes = %s, want %s", tc.name, got, tc.want)
		}
	}
}
