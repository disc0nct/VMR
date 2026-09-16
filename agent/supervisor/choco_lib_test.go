package main

// P1 fix TDD: choco-installed apps (nano, putty) land in
// C:\ProgramData\chocolatey\lib\<pkg>\<pkg>.nuspec but never appear in
// collectors.software (registry/dism only), so vulnerable apps produce zero
// findings. These tests pin the lib-dir inventory contract.

import (
	"os"
	"path/filepath"
	"testing"
)

const nanoNuspec = `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>nano</id>
    <version>2.4.1</version>
    <authors>Test</authors>
    <description>GNU nano editor</description>
  </metadata>
</package>`

const puttyNuspec = `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>putty</id>
    <version>0.79</version>
    <authors>Simon Tatham</authors>
    <description>PuTTY SSH client</description>
  </metadata>
</package>`

func writeNuspecFixture(t *testing.T, libDir, pkg, xml string) {
	t.Helper()
	pkgDir := filepath.Join(libDir, pkg)
	if err := os.MkdirAll(pkgDir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", pkgDir, err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, pkg+".nuspec"), []byte(xml), 0644); err != nil {
		t.Fatalf("write nuspec %s: %v", pkg, err)
	}
}

func TestChocoLibPackagesFromDirCollectsNanoAndPutty(t *testing.T) {
	libDir := t.TempDir()
	writeNuspecFixture(t, libDir, "nano", nanoNuspec)
	writeNuspecFixture(t, libDir, "putty", puttyNuspec)

	rows := chocoLibPackagesFromDir(libDir)
	got := map[string]string{}
	for _, r := range rows {
		got[r["name"]] = r["version"]
		if r["vendor"] != "choco" {
			t.Fatalf("vendor must be choco, got %v", r)
		}
	}
	if got["nano"] != "2.4.1" {
		t.Fatalf("want nano 2.4.1, got %v", got)
	}
	if got["putty"] != "0.79" {
		t.Fatalf("want putty 0.79, got %v", got)
	}
}

func TestChocoLibPackagesFromDirMissingIsEmpty(t *testing.T) {
	rows := chocoLibPackagesFromDir(filepath.Join(t.TempDir(), "does-not-exist"))
	if len(rows) != 0 {
		t.Fatalf("missing lib dir must yield empty (not error), got %v", rows)
	}
}

func TestParseChocoNuspec(t *testing.T) {
	id, ver, ok := parseChocoNuspec([]byte(nanoNuspec))
	if !ok || id != "nano" || ver != "2.4.1" {
		t.Fatalf("got %q %q %v", id, ver, ok)
	}
	if _, _, ok := parseChocoNuspec([]byte("not xml")); ok {
		t.Fatal("malformed nuspec must not parse")
	}
	if _, _, ok := parseChocoNuspec([]byte(`<package><metadata><id>only-id</id></metadata></package>`)); ok {
		t.Fatal("missing version must not parse")
	}
}
