package main

import "testing"

// Pure-selector unit tests for the MSI registry uninstall fallback
// (field-test round 3: manager-based software_remove cannot see mirror/MSI
// installs; msiexec /x by product code can).

func TestPickMsiUninstallTarget(t *testing.T) {
	gz := "{23170F69-40C1-2701-0022-000001000000}"
	np := "{F0A12D5B-1DE5-4ACB-9AC8-0A4D7A3F9D3F}"
	lines := []string{
		gz + "\t7-Zip 22.01 (x64)",
		np + "\tNotepad++",
		"7-Zip\tDisplay-name-key not a GUID must never match",
		"",
		"{BADGUID}",
		"{23170F69-40C1-2701-0022-000001000001}\tSudoku 1.0",
	}
	if id, ok := pickMsiUninstallTarget("7zip", lines); !ok || id != gz {
		t.Fatalf("7zip should match the 7-Zip GUID key, got %q ok=%v", id, ok)
	}
	if id, ok := pickMsiUninstallTarget("notepadplusplus", lines); !ok || id != np {
		t.Fatalf("notepadplusplus should match Notepad++, got %q ok=%v", id, ok)
	}
	if _, ok := pickMsiUninstallTarget("sudo", lines); ok {
		t.Fatal("'sudo' must never match 'sudoku' (prefix rule)")
	}
	if _, ok := pickMsiUninstallTarget("vlc", lines); ok {
		t.Fatal("unrelated name must not match")
	}
	if _, ok := pickMsiUninstallTarget("7z", lines); ok {
		t.Fatal("names shorter than 4 normalized chars are refused")
	}
	// deterministic shortest-display tiebreak
	a := "{AAAAAAAA-0000-0000-0000-000000000001}\t7-Zip"
	b := "{BBBBBBBB-0000-0000-0000-000000000002}\t7-Zip 22.01 (x64)"
	id, ok := pickMsiUninstallTarget("7zip", []string{b, a})
	if !ok || id != "{AAAAAAAA-0000-0000-0000-000000000001}" {
		t.Fatalf("shortest display should win, got %v", id)
	}
}
