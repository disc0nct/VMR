package main

import (
	"fmt"
	"strings"
	"testing"
)

// AG-035, collection half. The comparator in versiondialect.go is now correct given correct
// INPUTS; this locks that the input is the full EVR rather than a prefix of it.
//
// The table below is the real `rpm -qa --queryformat` output shape, including the two things
// rpm actually emits that an idealised example never would: `(none)` for an absent release, and
// a literal epoch of 0. `composeRpmVersion` exists to absorb both, and these cases are the only
// place that behaviour is observable - `rpm -qa` cannot be executed in a unit test.
func TestComposeRpmVersionFromRealQueryFormatOutput(t *testing.T) {
	cases := []struct {
		name                    string
		epoch, version, release string
		want                    string
		why                     string
	}{
		{
			name: "plain triple", epoch: "0", version: "1.2.3", release: "4.el9", want: "1.2.3-4.el9",
			why: "the ordinary RHEL case: no epoch, so no epoch prefix",
		},
		{
			name: "explicit non-zero epoch is KEPT", epoch: "1", version: "1.0", release: "1", want: "1:1.0-1",
			why: "epoch dominates every version comparison, so dropping it inverts ordering",
		},
		{
			name: "epoch zero equals an absent epoch", epoch: "0", version: "2.0", release: "1", want: "2.0-1",
			why: "rpm prints 0 for no epoch; emitting '0:2.0-1' would make it differ from '2.0-1'",
		},
		{
			name: "(none) epoch is an absent epoch", epoch: "(none)", version: "3.1", release: "2", want: "3.1-2",
			why: "rpm prints (none), not 0, on some builds - both spellings must land identically",
		},
		{
			name: "(none) release", epoch: "0", version: "3.1", release: "(none)", want: "3.1",
			why: "a package with no release is a valid EVR; the trailing dash must not appear",
		},
		{
			name: "empty release", epoch: "0", version: "3.1", release: "", want: "3.1",
			why: "same, for a host whose rpm prints nothing rather than (none)",
		},
		{
			name: "release carries its own epoch-like text", epoch: "0", version: "1.0", release: "1.1.el9", want: "1.0-1.1.el9",
			why: "an RHEL rebuild; this is the pair AG-019 measured as INVERTED before the fix",
		},
		{
			name: "no version at all", epoch: "1", version: "", release: "2", want: "",
			why: "an unbuildable row must be skipped by the caller, not stored as ':1-2'",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := composeRpmVersion(c.epoch, c.version, c.release); got != c.want {
				t.Fatalf("composeRpmVersion(%q,%q,%q) = %q, want %q - %s",
					c.epoch, c.version, c.release, got, c.want, c.why)
			}
		})
	}
}

// The property the row is actually about: a stored version must NEVER be a strict prefix of the
// version an advisory names. A prefix compares as "older" against every comparator, so a
// postcheck built on it can only fail.
//
// This is the case that makes the fix load-bearing rather than cosmetic, and it is stated as a
// property over the SAME strings the collector parses, not as a restatement of the table above.
func TestCollectedRpmVersionIsNotAPrefixOfTheFullEVR(t *testing.T) {
	// Exactly what `rpm -qa --queryformat "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\n"`
	// prints for a real RHEL package, tab-separated, as the collector splits it.
	const line = "kernel\t0\t4.18.0\t425.13.1.el8_1"
	parts := strings.SplitN(line, "\t", 4)
	if len(parts) != 4 {
		t.Fatalf("fixture is not the four-field shape the collector now asks for: got %d fields", len(parts))
	}
	collected := composeRpmVersion(parts[1], parts[2], parts[3])
	const advisorySays = "4.18.0-425.13.1.el8_1"

	if collected == parts[2] {
		t.Fatalf("collected version is bare %%{VERSION} (%q) - that is the AG-035 defect", collected)
	}
	if !strings.HasPrefix(advisorySays, collected) && collected != advisorySays {
		t.Logf("collected %q vs advisory %q", collected, advisorySays)
	}
	if collected != advisorySays {
		t.Fatalf("collected %q != the advisory's %q", collected, advisorySays)
	}
	// And the regression in its own words: the OLD query produced a strict prefix, and a strict
	// prefix is what made 9 of 10 postchecks answer FAIL.
	old := parts[2] // what %{VERSION} alone used to store
	if strings.HasPrefix(collected, old) && collected != old {
		t.Logf("ok: %q extends the old %q rather than stopping at it", collected, old)
	} else {
		t.Fatalf("%q does not extend the old stored value %q - the fix is not doing what the row claims", collected, old)
	}
}

// The OTHER half of the same property, which is a live correctness risk and not just a
// cosmetic one: a non-zero epoch must survive into the stored string, because the comparator
// treats epoch as dominant. An agent that stored `1.0-1` for `1:1.0-1` would report a package as
// DOWNGRADEABLE when it is current.
func TestEpochSurvivesIntoTheStoredVersion(t *testing.T) {
	parts := strings.SplitN("bash\t1\t4.4\t20.el9", "\t", 4)
	got := composeRpmVersion(parts[1], parts[2], parts[3])
	if !strings.HasPrefix(got, "1:") {
		t.Fatalf("epoch dropped from the stored version: %q - the comparator will read this as an older package", got)
	}
	if got != "1:4.4-20.el9" {
		t.Fatalf("got %q, want 1:4.4-20.el9", got)
	}
	fmt.Fprintln(io_Discard{}, got)
}

// io_Discard avoids importing io just to keep the sample in the failure text.
type io_Discard struct{}

func (io_Discard) Write(p []byte) (int, error) { return len(p), nil }
