# VMR Agent — Offline Durability (Disk Queue)

All off-device sends go through ONE queue: `<DataDir>/queue/` (created 0700).
Used by inventory, results, and any transport failure (`tryPost` error path).

## Layout

- Files: `<unixnano>_<seq6>_<hash6>.json` (atomic names; `enqueueSeq` atomic
  counter disambiguates same-tick writes).
- Format: `queuedItem{Path string, Body json.RawMessage}` — the replay target
  plus the raw payload.

## Constants

- `queueTTL = 7 * 24h` — files older than 7 days are dropped on drain.
- `maxQueueBytes = 100 MB` — dir-size cap (regular files); a full queue drops
  new payloads (`queue full ... - dropping payload for <path>`).

## Write path (`enqueueTo`, main.go:204)

```
enqueueTo(cfg, path, payload)
  1. os.MkdirAll(queueDir, 0700)
  2. if queueDirSize(dir) >= maxQueueBytes → error (payload dropped)
  3. env = json.Marshal(queuedItem{Path, Body})
  4. os.WriteFile(fn, env, 0600)
```

## Replay path (`drainQueue`, main.go:259)

Runs at the top of **every successful heartbeat** (`heartbeat()` line 7432).

```
for each file in queueDir:
  1. expired?  (mtime older than queueTTL) → os.Remove, continue
  2. resolveQueuedTarget → (path, body); legacy files with empty path replay to
     /api/v1/agents/<deviceID>/inventory
  3. POST (tryPostBulk for /inventory, tryPost otherwise)
  4. verdict = queueReplayVerdict(status):
       2xx            → queueReplayRemove      (os.Remove)
       400–499        → queueReplayQuarantine  (rename to <file>.poison — server
                        rejected it and never will; evidence preserved)
       other (>=500)  → break                  (server unreachable — preserve order)
  5. transport error  → break (order preserved: replay in file order)
```

Order is preserved — files replay in the order they were written.

## The queue never wipes identity

`queueReplayVerdict` NEVER returns a "wipe identity" verdict: a queued payload is
old by definition, so its 401 is not evidence the current identity is stale.
A genuinely stale identity is detected by the LIVE heartbeat (`noteDeviceStatus`).
(A shipped defect called noteDeviceStatus here and wiped identity on poison files;
the verdict function is now the guard.)

## Related AG-022 durability — the attempt journal

Separate from the command queue: `attempt_journal.go` records command attempts
(`markAttemptStarted` AFTER signature verify, BEFORE the executor) into
`<DataDir>/attempts.json` (path via `attemptJournalPath`). Outcomes recorded on
`reportCommandResult` (`markAttemptCompleted`); `reconcileAttemptJournal` runs at
boot and `unresolvedAttempts` reports incomplete ones in the heartbeat. This is
the agent's honest answer to "how did this end?" when the platform is down.
