package main

// Tests for console-output decoding (encoding pipeline hardening).
// Contract, platform-independent: valid UTF-8 passes byte-identical;
// invalid bytes NEVER propagate as mojibake (decoded via console code page
// on Windows, sanitized elsewhere). All literals ASCII-safe via escapes
// (this file must survive any editor transcoding).

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDecodeConsoleOutputPassthrough(t *testing.T) {
	cases := []string{
		"",
		"plain ascii 123",
		"caf\u00e9",          // latin-1 acute e, valid UTF-8
		"Unicode \u4e2d\u6587 \u2014 \u2192", // CJK + em dash + arrow
		"mixed \u00e9 ok",
	}
	for _, in := range cases {
		if got := decodeConsoleOutput([]byte(in)); got != in {
			t.Fatalf("valid UTF-8 must pass byte-identical, in=%q got=%q", in, got)
		}
	}
}

func TestDecodeConsoleOutputNeverEmitsInvalidUTF8(t *testing.T) {
	bad := [][]byte{
		{0xff, 0xfe, 0x41},
		{'o', 'k', 0x94},
		{0xe2, 0x28, 0x61},
		{0xc3},
	}
	for _, b := range bad {
		got := decodeConsoleOutput(b)
		if !utf8.ValidString(got) {
			t.Fatalf("output must always be valid UTF-8, input=% x got=%q", b, got)
		}
		if !strings.HasPrefix(got, "o") && len(b) > 0 && b[0] == 'o' {
			t.Fatalf("decodable ASCII prefix must survive, input=% x got=%q", b, got)
		}
	}
}

func TestDecodeConsoleOutputEmpty(t *testing.T) {
	if got := decodeConsoleOutput(nil); got != "" {
		t.Fatalf("nil must decode to empty, got %q", got)
	}
	if got := decodeConsoleOutput([]byte{}); got != "" {
		t.Fatalf("empty must decode to empty, got %q", got)
	}
}
