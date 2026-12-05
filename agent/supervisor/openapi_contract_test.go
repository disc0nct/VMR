package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// THE AGENT -> OPENAPI PATH CONTRACT.
//
// docs/api/openapi.json is generated from the server's mounted Express tree and
// published as the API contract. The agent is the largest consumer of that
// contract, and its paths are assembled with fmt.Sprintf, so a server-side
// rename (or an agent-side typo) cannot be caught by either side's compiler.
//
// This file pins the literal each endpoint is built from to the file that
// still contains it, then requires the exact method+template in the published
// document. The source-needle check is deliberate: a table alone would keep
// passing after the agent stopped using a path, which is the stale-claim trap
// this repository has paid for before (WK-034, the action vocabulary path).
//
// The action enum is compared in the SAME direction: the published
// RemediationTaskCreate enum must equal the server's createSchema enum, and the
// agent's real gate may exceed it only through the declared asymmetries below.

type openAPIComponentSchema struct {
	Properties map[string]struct {
		Enum []string `json:"enum"`
	} `json:"properties"`
}

type openAPIDocument struct {
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components struct {
		Schemas map[string]openAPIComponentSchema `json:"schemas"`
	} `json:"components"`
}

type declaredAgentEndpoint struct {
	Method string
	Path   string // OpenAPI template
	File   string // repository-relative file that still contains Needle
	Needle string
}

// Every path the shipped agent builds, with the literal it is built from.
// Tests that embed an endpoint string are intentionally NOT the source here:
// this table is about production behaviour, not fixtures.
var declaredAgentEndpoints = []declaredAgentEndpoint{
	{"POST", "/api/v1/agents/{id}/inventory", "agent/supervisor/main.go", "/api/v1/agents/%s/inventory"},
	{"POST", "/api/v1/agents/{id}/heartbeat", "agent/supervisor/main.go", "/api/v1/agents/%s/heartbeat?wait=25000"},
	{"POST", "/api/v1/agents/{id}/posture", "agent/supervisor/posture.go", "/api/v1/agents/%s/posture"},
	{"POST", "/api/v1/remediations/{id}/result", "agent/supervisor/main.go", "/api/v1/remediations/%s/result"},
	{"POST", "/api/v1/enroll", "agent/supervisor/main.go", `"/api/v1/enroll"`},
	{"POST", "/api/v1/agent/result-key/challenge", "agent/supervisor/est.go", `"/api/v1/agent/result-key/challenge"`},
	{"POST", "/api/v1/agent/result-key", "agent/supervisor/main.go", `"/api/v1/agent/result-key"`},
	{"POST", "/api/v1/agent/est/simpleenroll", "agent/supervisor/est.go", `estAgentSimpleEnrollPath = "/api/v1/agent/est/simpleenroll"`},
	{"POST", "/api/v1/agent/est/simplereenroll", "agent/supervisor/est.go", `estAgentSimpleRenewPath = "/api/v1/agent/est/simplereenroll"`},
	{"GET", "/api/v1/agent/download/{file}", "agent/supervisor/main.go", `"/api/v1/agent/download/"`},
	{"GET", "/api/v1/agent/trivy/manifest", "agent/supervisor/main.go", `"/api/v1/agent/trivy/manifest?os="`},
	{"GET", "/api/v1/agent/trivy/binary", "agent/supervisor/main.go", `"/api/v1/agent/trivy/binary?os="`},
	{"GET", "/api/v1/agent/trivy/db", "agent/supervisor/main.go", `"/api/v1/agent/trivy/db"`},
	{"GET", "/api/v1/agent/posture/manifest", "agent/supervisor/posture.go", `"/api/v1/agent/posture/manifest"`},
	{"GET", "/api/v1/agent/posture/lynis", "agent/supervisor/posture.go", `"/api/v1/agent/posture/lynis"`},
	{"GET", "/api/v1/agent/posture/apotrope", "agent/supervisor/posture.go", `"/api/v1/agent/posture/apotrope"`},
	{"GET", "/api/v1/agent/managers/manifest", "agent/supervisor/managers.go", `"/api/v1/agent/managers/manifest"`},
	{"GET", "/api/v1/agent/managers/{kind}", "agent/supervisor/managers.go", `"/api/v1/agent/managers/"`},
	{"GET", "/api/v1/agent/packages/manifest", "agent/supervisor/packages.go", `"/api/v1/agent/packages/manifest"`},
	{"GET", "/api/v1/agent/packages/{app}", "agent/supervisor/packages.go", `"/api/v1/agent/packages/"`},
}

// Gate actions with no server createSchema entry. Each must still be REAL:
// present in the agent gate, absent from the published server enum, and named
// here with the reason. An entry that stops being an asymmetry fails the test.
var declaredAgentOnlyActions = map[string]string{
	"self_update_windows": "agent-only alias accepted by the gate; no server caller emits it",
	"self_update_linux":   "agent-only alias accepted by the gate; no server caller emits it",
	"posture_audit":       "a measurement, dispatched through /posture/* rather than /remediations",
}

func readOpenAPI(t *testing.T) openAPIDocument {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "api", "openapi.json"))
	if err != nil {
		t.Fatalf("cannot read the published OpenAPI document: %v\n  The agent contract is checked against it; a missing "+
			"file must fail, not skip.", err)
	}
	var doc openAPIDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("docs/api/openapi.json is not valid JSON: %v", err)
	}
	return doc
}

func openAPIOperationCount(doc openAPIDocument) int {
	n := 0
	for _, item := range doc.Paths {
		n += len(item)
	}
	return n
}

func TestAgentEndpointsMatchPublishedOpenAPI(t *testing.T) {
	doc := readOpenAPI(t)
	if len(doc.Paths) < 50 {
		t.Fatalf("published document has only %d paths - the comparisons below would prove nothing", len(doc.Paths))
	}
	if n := openAPIOperationCount(doc); n <= 150 {
		t.Fatalf("published document has only %d operations; the contract requires more than 150", n)
	}
	if len(declaredAgentEndpoints) < 15 {
		t.Fatalf("only %d agent endpoints declared - the table is not the shipped surface", len(declaredAgentEndpoints))
	}

	for _, endpoint := range declaredAgentEndpoints {
		source, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(endpoint.File)))
		if err != nil {
			t.Fatalf("%s: cannot read source to prove the endpoint is still emitted: %v", endpoint.Path, err)
		}
		if !strings.Contains(string(source), endpoint.Needle) {
			t.Fatalf("%s is declared against %s, but the literal %q is no longer there.\n"+
				"  Update this table and the server contract together; a declared endpoint that the agent stopped "+
				"building is a stale claim, not coverage.", endpoint.Path, endpoint.File, endpoint.Needle)
		}
		item, ok := doc.Paths[endpoint.Path]
		if !ok {
			t.Fatalf("agent calls %s %s, but the published OpenAPI document has no such path", endpoint.Method, endpoint.Path)
		}
		if _, ok := item[strings.ToLower(endpoint.Method)]; !ok {
			methods := make([]string, 0, len(item))
			for m := range item {
				methods = append(methods, strings.ToUpper(m))
			}
			sort.Strings(methods)
			t.Fatalf("agent calls %s %s, but the published document mounts only %v", endpoint.Method, endpoint.Path, methods)
		}
	}
	t.Logf("agent endpoint paths: %d declared, %d paths / %d operations published",
		len(declaredAgentEndpoints), len(doc.Paths), openAPIOperationCount(doc))
}

func TestPublishedRemediationActionEnumMatchesServer(t *testing.T) {
	doc := readOpenAPI(t)
	schema, ok := doc.Components.Schemas["RemediationTaskCreate"]
	if !ok {
		t.Fatal("published document has no components.schemas.RemediationTaskCreate")
	}
	publishedList := schema.Properties["action"].Enum
	if len(publishedList) < 15 {
		t.Fatalf("published action enum has only %d values - the comparison would prove nothing", len(publishedList))
	}
	published := map[string]bool{}
	for _, action := range publishedList {
		published[action] = true
	}
	server := mustActionSet(t, serverEnumRe, serverCreateSchemaFile, "server createSchema enum")

	missingFromDocument := []string{}
	for action := range server {
		if !published[action] {
			missingFromDocument = append(missingFromDocument, action)
		}
	}
	sort.Strings(missingFromDocument)
	if len(missingFromDocument) > 0 {
		t.Fatalf("server createSchema accepts actions the published document omits: %v\n"+
			"  Regenerate docs/api/openapi.json; the document is the cross-language contract clients read.", missingFromDocument)
	}
	extraInDocument := []string{}
	for action := range published {
		if !server[action] {
			extraInDocument = append(extraInDocument, action)
		}
	}
	sort.Strings(extraInDocument)
	if len(extraInDocument) > 0 {
		t.Fatalf("published action enum names actions the server createSchema refuses: %v", extraInDocument)
	}

	// The agent gate is allowed to be a SUPERSET, but only through declared,
	// still-real asymmetries.
	gate := map[string]bool{}
	for action := range commandAllowedActions {
		gate[action] = true
	}
	if len(gate) < 15 {
		t.Fatalf("agent gate has only %d actions - the comparison would pass vacuously", len(gate))
	}
	for action := range gate {
		if published[action] {
			continue
		}
		if _, declared := declaredAgentOnlyActions[action]; declared {
			continue
		}
		t.Fatalf("agent gate accepts %q but neither the published document nor declaredAgentOnlyActions names it", action)
	}
	for action, why := range declaredAgentOnlyActions {
		if !gate[action] {
			t.Errorf("declaredAgentOnlyActions names %q, but the agent gate no longer accepts it (%s) - delete the entry", action, why)
		}
		if published[action] {
			t.Errorf("declaredAgentOnlyActions says %q is agent-only, but the published server enum now has it (%s) - delete the entry", action, why)
		}
	}
	t.Logf("action vocabulary: published=%d server createSchema=%d agent gate=%d declaredAgentOnly=%d",
		len(published), len(server), len(gate), len(declaredAgentOnlyActions))
}
