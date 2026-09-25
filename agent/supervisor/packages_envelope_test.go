package main

import (
	"strings"
	"testing"
)

// AG-001: a package/MSI/MSU download URL is the one agent input that turns a
// signed command into executed third-party bytes. packages.go must therefore
// match the URL, its size, its digest, and the signing key id against the
// SIGNED artifact array before anything is fetched.

func artifactFixture() []CommandArtifactV1 {
	return []CommandArtifactV1{
		{Kind: "agent-binary", URL: "https://vmr.example/api/v1/agent/download/vmr-agent-linux-amd64", SizeBytes: 4321, SHA256: strings.Repeat("a", 64), KeyID: "p0-command-key"},
		{Kind: "msu", URL: "https://vmr.example/api/v1/agent/msu/5066587", SizeBytes: 4096, SHA256: strings.Repeat("b", 64), KeyID: "p0-command-key"},
	}
}

func TestPackageArtifactURLMustMatchASignedRecord(t *testing.T) {
	artifacts := artifactFixture()
	got, err := signedArtifactForURL(artifacts, "https://vmr.example/api/v1/agent/msu/5066587")
	if err != nil {
		t.Fatalf("signed artifact URL must resolve: %v", err)
	}
	if got.Kind != "msu" || got.SizeBytes != 4096 || got.SHA256 != strings.Repeat("b", 64) || got.KeyID != "p0-command-key" {
		t.Fatalf("wrong record returned: %+v", got)
	}
	// Anything the server did not sign is refused before a socket is opened.
	for _, url := range []string{
		"https://attacker.example/evil.msi",
		"https://vmr.example/api/v1/agent/msu/9999999",
		"https://vmr.example/api/v1/agent/msu/5066587/../../etc/passwd",
		"",
	} {
		if _, err := signedArtifactForURL(artifacts, url); err == nil {
			t.Fatalf("unsigned artifact URL accepted: %q", url)
		}
	}
	if _, err := signedArtifactForURL(nil, "https://vmr.example/api/v1/agent/msu/5066587"); err == nil {
		t.Fatal("empty artifact list accepted a download")
	}
}

func TestPackageArtifactDigestSizeAndKeyIDMustAllMatch(t *testing.T) {
	artifacts := artifactFixture()
	artifact := artifacts[1]
	// The params digest and the signed digest are the same value; a mismatch
	// between them is the classic "signed one URL, downloaded another" split.
	if err := verifySignedArtifact(artifacts, artifact.URL, artifact.SHA256, artifact.SizeBytes); err != nil {
		t.Fatalf("matching record refused: %v", err)
	}
	if err := verifySignedArtifact(artifacts, artifact.URL, strings.Repeat("c", 64), artifact.SizeBytes); err == nil {
		t.Fatal("params digest not present in the signed record was accepted")
	}
	if err := verifySignedArtifact(artifacts, artifact.URL, artifact.SHA256, artifact.SizeBytes+1); err == nil {
		t.Fatal("size mismatch was accepted")
	}
	// A record with no key id is not attributable to a signing key.
	keyless := []CommandArtifactV1{{Kind: "msu", URL: artifact.URL, SizeBytes: artifact.SizeBytes, SHA256: artifact.SHA256}}
	if _, err := signedArtifactForURL(keyless, artifact.URL); err == nil {
		t.Fatal("artifact without a key id was accepted")
	}
	// A malformed digest is never signed off.
	malformed := []CommandArtifactV1{{Kind: "msu", URL: artifact.URL, SizeBytes: artifact.SizeBytes, SHA256: "not-a-digest", KeyID: "k"}}
	if _, err := signedArtifactForURL(malformed, artifact.URL); err == nil {
		t.Fatal("artifact with a malformed digest was accepted")
	}
}
