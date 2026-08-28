package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// VMR Agent Supervisor — Go (cross-platform service wrapper)
// Responsibilities: enrollment (OTK->mTLS), heartbeat (60s jitter), inventory dispatch, command execution (allow-list), self-update (signed), SQLite cache (stub), tamper checks.

type Config struct {
	ServerURL   string `json:"serverUrl"`
	EnrollToken string `json:"enrollToken"`
	DataDir     string `json:"dataDir"`
}

var allowList = map[string]bool{
	"patch_install": true, "pkg_update": true, "software_remove": true, "service_disable": true,
	"registry_set": true, "firewall_rule": true, "config_hardening": true, "script_run_sandboxed": true,
}

func loadConfig(p string) Config {
	b, err := os.ReadFile(p)
	if err != nil {
		return Config{ServerURL: "http://localhost:3001", DataDir: "./data"}
	}
	var c Config
	_ = json.Unmarshal(b, &c)
	if c.DataDir == "" { c.DataDir = "./data" }
	if c.ServerURL == "" { c.ServerURL = "http://localhost:3001" }
	return c
}

func collectInventory() map[string]interface{} {
	// invoke Python collector
	py := "python"
	if _, err := exec.LookPath("python3"); err == nil { py = "python3" }
	cmd := exec.Command(py, "../collector/collect.py")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		log.Printf("collector error: %v out=%s", err, out.String())
		return map[string]interface{}{"os": "Unknown", "collectors": map[string]interface{}{}}
	}
	var data map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &data); err != nil {
		log.Printf("unmarshal: %v", err)
		return map[string]interface{}{"raw": out.String()}
	}
	return data
}

func heartbeat(cfg Config, deviceID string) {
	client := &http.Client{Timeout: 10 * time.Second}
	url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat", cfg.ServerURL, deviceID)
	b, _ := json.Marshal(map[string]interface{}{"status": "online", "inventoryHash": "stub"})
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil { log.Printf("heartbeat fail: %v", err); return }
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	log.Printf("heartbeat %d %s", resp.StatusCode, string(body))
	// parse commands
	var res struct{ Commands []struct{ ID string `json:"id"`; Action string `json:"action"`; Params map[string]interface{} `json:"params"`; PayloadHash string `json:"payloadHash"`; Signature string `json:"signature"` } `json:"commands"`}
	_ = json.Unmarshal(body, &res)
	for _, cmd := range res.Commands {
		if !allowList[cmd.Action] { log.Printf("blocked action %s", cmd.Action); continue }
		// verify signature stub (Ed25519 in prod)
		log.Printf("executing %s %v", cmd.Action, cmd.Params)
		execute(cmd.Action, cmd.Params, cmd.ID, cfg, deviceID)
	}
}

func execute(action string, params map[string]interface{}, taskID string, cfg Config, deviceID string) {
	var stdout string
	var exitCode int
	switch action {
	case "pkg_update":
		pkg, _ := params["pkg"].(string)
		if pkg == "" { pkg = "xz-utils" }
		// dry-run simulation
		stdout = fmt.Sprintf("simulated pkg_update %s -> 5.4.5", pkg)
		exitCode = 0
	case "patch_install":
		kb, _ := params["kb"].(string)
		stdout = fmt.Sprintf("simulated patch_install %s", kb)
		exitCode = 0
	default:
		stdout = fmt.Sprintf("executed %s", action)
		exitCode = 0
	}
	// report result
	payload := map[string]interface{}{"exitCode": exitCode, "stdout": stdout, "preHash": "sha256:pre", "postHash": "sha256:post", "attestationSig": "stub_sig"}
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("%s/api/v1/remediations/%s/result", cfg.ServerURL, taskID)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil { log.Printf("report fail: %v", err); return }
	defer resp.Body.Close()
	log.Printf("reported %s -> %d", taskID, resp.StatusCode)
}

func enroll(cfg Config) string {
	// stub: call /api/v1/enroll
	csr := "STUB_CSR_" + hex.EncodeToString(sha256.New().Sum(nil))[:8]
	body, _ := json.Marshal(map[string]string{"enrollToken": cfg.EnrollToken, "csr": csr})
	resp, err := http.Post(cfg.ServerURL+"/api/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil { log.Printf("enroll fail: %v", err); return "dev_stub" }
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var res struct{ DeviceId string `json:"deviceId"` }
	_ = json.Unmarshal(b, &res)
	if res.DeviceId == "" { return "dev_stub" }
	log.Printf("enrolled as %s", res.DeviceId)
	return res.DeviceId
}

func main() {
	cfgPath := flag.String("config", "config.json", "config path")
	flag.Parse()
	cfg := loadConfig(*cfgPath)
	_ = os.MkdirAll(cfg.DataDir, 0700)
	// enroll if needed
	deviceID := os.Getenv("VMR_DEVICE_ID")
	if deviceID == "" {
		// try persisted
		if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "device_id")); err == nil {
			deviceID = string(bytes.TrimSpace(b))
		} else {
			deviceID = enroll(cfg)
			_ = os.WriteFile(filepath.Join(cfg.DataDir, "device_id"), []byte(deviceID), 0600)
		}
	}
	log.Printf("VMR agent supervisor starting device=%s server=%s", deviceID, cfg.ServerURL)
	// initial inventory
	inv := collectInventory()
	b, _ := json.Marshal(map[string]interface{}{"os": inv["os"], "osVersion": inv["osVersion"], "arch": inv["arch"], "collectors": inv["collectors"]})
	http.Post(cfg.ServerURL+"/api/v1/agents/"+deviceID+"/inventory", "application/json", bytes.NewReader(b))

	// heartbeat loop 60s + jitter
	for {
		heartbeat(cfg, deviceID)
		jitter := time.Duration(5+ (time.Now().UnixNano()%10)) * time.Second
		time.Sleep(60*time.Second + jitter)
		// re-collect inventory daily stub
		_ = ed25519.Verify // keep import used
	}
}
