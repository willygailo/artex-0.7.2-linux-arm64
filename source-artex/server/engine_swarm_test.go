package server

import "testing"

func TestSwarmPerRoleConcurrencyCaps(t *testing.T) {
	e := &Engine{}
	// service_worker cap is 1
	if !e.tryAcquireRoleSlot("t1", "service_worker", "work#1") {
		t.Fatal("first service_worker slot should succeed")
	}
	if e.tryAcquireRoleSlot("t1", "service_worker", "work#2") {
		t.Fatal("second service_worker slot should be blocked by cap=1")
	}
	// recon_worker (cap=3) should still acquire concurrently on the same task
	if !e.tryAcquireRoleSlot("t1", "recon_worker", "work#2") {
		t.Fatal("recon_worker slot should succeed while service_worker is busy")
	}
	// releasing frees the slot cleanly
	e.releaseRoleSlot("t1", "service_worker", "work#1")
	if !e.tryAcquireRoleSlot("t1", "service_worker", "work#3") {
		t.Fatal("service_worker slot should succeed after release")
	}
	// generic worker is unbounded by role cap (bounded only by pool size)
	for i := 0; i < 5; i++ {
		if !e.tryAcquireRoleSlot("t1", "worker", "work#gen") {
			t.Fatalf("generic worker slot %d should succeed", i)
		}
	}
}

func TestFormatWorkerLabelIncludesSpecialistRole(t *testing.T) {
	if got := formatWorkerLabel("work#2", "nuclei_worker", 42); got != "work#2 [nuclei_worker] · #42" {
		t.Fatalf("unexpected specialist label: %q", got)
	}
	if got := formatWorkerLabel("work#2", "worker", 42); got != "work#2 · #42" {
		t.Fatalf("unexpected generic label: %q", got)
	}
}

func TestSwarmRolePauseAndCapOverride(t *testing.T) {
	e := &Engine{}
	paused := true
	cap2 := 2
	gotPaused, gotCap := e.SetRoleControl("t2", "service_worker", &paused, &cap2)
	if !gotPaused || gotCap != 2 {
		t.Fatalf("expected paused=true cap=2, got %v %d", gotPaused, gotCap)
	}
	if e.tryAcquireRoleSlot("t2", "service_worker", "work#1") {
		t.Fatal("paused role must reject slot acquisition")
	}
	resumed := false
	e.SetRoleControl("t2", "service_worker", &resumed, nil)
	if !e.tryAcquireRoleSlot("t2", "service_worker", "work#1") || !e.tryAcquireRoleSlot("t2", "service_worker", "work#2") {
		t.Fatal("resumed role with override cap=2 should allow 2 concurrent slots")
	}
	if e.tryAcquireRoleSlot("t2", "service_worker", "work#3") {
		t.Fatal("third slot should be blocked by override cap=2")
	}
}
