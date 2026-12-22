package server

import "testing"

func TestSwarmPerRoleConcurrencyCaps(t *testing.T) {
	e := &Engine{}
	// service-worker cap is 1
	if !e.tryAcquireRoleSlot("t1", "service-worker", "work#1") {
		t.Fatal("first service-worker slot should succeed")
	}
	if e.tryAcquireRoleSlot("t1", "service-worker", "work#2") {
		t.Fatal("second service-worker slot should be blocked by cap=1")
	}
	// recon-worker (cap=3) should still acquire concurrently on the same task
	if !e.tryAcquireRoleSlot("t1", "recon-worker", "work#2") {
		t.Fatal("recon-worker slot should succeed while service-worker is busy")
	}
	// releasing frees the slot cleanly
	e.releaseRoleSlot("t1", "service-worker", "work#1")
	if !e.tryAcquireRoleSlot("t1", "service-worker", "work#3") {
		t.Fatal("service-worker slot should succeed after release")
	}
	// generic worker is unbounded by role cap (bounded only by pool size)
	for i := 0; i < 5; i++ {
		if !e.tryAcquireRoleSlot("t1", "worker", "work#gen") {
			t.Fatalf("generic worker slot %d should succeed", i)
		}
	}
}

func TestFormatWorkerLabelIncludesSpecialistRole(t *testing.T) {
	if got := formatWorkerLabel("work#2", "nuclei-worker", 42); got != "work#2 [nuclei-worker] · #42" {
		t.Fatalf("unexpected specialist label: %q", got)
	}
	if got := formatWorkerLabel("work#2", "worker", 42); got != "work#2 · #42" {
		t.Fatalf("unexpected generic label: %q", got)
	}
}
