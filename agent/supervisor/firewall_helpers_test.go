package main

import "testing"

// Field-test round 3 hardening: firewallShouldBlock must understand the
// string form of `block` (JSON round-trips through params as strings), and
// safeRuleName must gate operator-provided rule names.

func TestFirewallShouldBlockStringForms(t *testing.T) {
	cases := []struct {
		in   map[string]interface{}
		want bool
	}{
		{map[string]interface{}{"block": true}, true},
		{map[string]interface{}{"block": false}, false},
		{map[string]interface{}{"block": "true"}, true},
		{map[string]interface{}{"block": "false"}, false},
		{map[string]interface{}{"block": "FALSE"}, false},
		{map[string]interface{}{}, true},
		{nil, true},
	}
	for i, c := range cases {
		if got := firewallShouldBlock(c.in); got != c.want {
			t.Fatalf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

func TestSafeRuleName(t *testing.T) {
	ok := []string{"vmr-ft3-block", "VMR-in-8099", "a.b_c-d 1"}
	bad := []string{"", "has|pipe", "semi;colon", "back\\slash", "q'quote", "dollar$", "amp&", "newline\n", string(make([]byte, 65))}
	for _, s := range ok {
		if !safeRuleName(s) {
			t.Fatalf("expected ok: %q", s)
		}
	}
	for _, s := range bad {
		if safeRuleName(s) {
			t.Fatalf("expected reject: %q", s)
		}
	}
}
