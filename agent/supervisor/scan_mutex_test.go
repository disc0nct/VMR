package main

// #14: one scanner run at a time per agent process.
//
// `run_scan` can be delivered while the heartbeat's periodic inventory is
// already scanning. Two `trivy rootfs /` processes double the CPU and I/O and
// race the DB cache; the live campaign saw exactly that after the stuck
// run_scan task was re-delivered.

import (
	"sync"
	"testing"
	"time"
)

func TestWithScanLockSerialisesConcurrentScans(t *testing.T) {
	var mu sync.Mutex
	inside := 0
	maxInside := 0
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			withScanLock(func() {
				mu.Lock()
				inside++
				if inside > maxInside {
					maxInside = inside
				}
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				mu.Lock()
				inside--
				mu.Unlock()
			})
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("scanner runs overlapped: max concurrent = %d, want 1", maxInside)
	}
}
