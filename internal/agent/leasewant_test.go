package agent

import (
	"context"
	"testing"
	"time"
)

// Byte lease v2: a user that spent half of its current lease asks for more
// once per ceiling; a new ceiling clears the request; a held user asks too.
func TestLeaseWantHalfSpentOncePerCeiling(t *testing.T) {
	var w leaseWant
	w.granted(map[int64]int64{7: 200, 8: 1000}, nil, map[int64]int64{7: 100, 8: 0})
	lim := map[int64]int64{7: 200, 8: 1000}
	if w.check(lim, map[int64]int64{7: 120, 8: 10}, map[int64]int64{7: 10, 8: 10}, nil, nil) {
		t.Fatal("30 % of the lease spent: no request yet")
	}
	if !w.check(lim, map[int64]int64{7: 140, 8: 10}, map[int64]int64{7: 10, 8: 10}, nil, nil) {
		t.Fatal("half of the lease spent: request")
	}
	gen, _, list := w.snapshot()
	if gen != 1 || len(list) != 1 || list[0] != 7 {
		t.Fatalf("want list: gen %d %v", gen, list)
	}
	if w.check(lim, map[int64]int64{7: 190, 8: 10}, map[int64]int64{7: 5, 8: 10}, nil, nil) {
		t.Fatal("already asked at this ceiling: no new generation")
	}
	// same ceiling sent again: the request stays
	w.granted(map[int64]int64{7: 200}, nil, map[int64]int64{7: 190})
	if _, _, l := w.snapshot(); len(l) != 1 {
		t.Fatalf("an unchanged ceiling must keep the request: %v", l)
	}
	// raised: cleared, base moves to the counter at the raise
	w.granted(map[int64]int64{7: 400}, nil, map[int64]int64{7: 190})
	lim[7] = 400
	if _, _, l := w.snapshot(); len(l) != 0 {
		t.Fatalf("a new ceiling must clear the request: %v", l)
	}
	if w.check(lim, map[int64]int64{7: 250, 8: 10}, map[int64]int64{7: 1, 8: 10}, nil, nil) {
		t.Fatal("29 % of the new lease: no request")
	}
	// an idle user is never asked for, even past half
	if w.check(map[int64]int64{8: 1000}, map[int64]int64{8: 900}, nil, nil, nil) {
		t.Fatal("idle user (nothing pending) must not ask")
	}
	// held: asks even when idle
	if !w.check(map[int64]int64{8: 1000}, map[int64]int64{8: 1000}, nil, map[int64]bool{8: true}, nil) {
		t.Fatal("a held user asks for more")
	}
	w.granted(nil, []int64{8}, nil)
	if _, _, l := w.snapshot(); len(l) != 0 {
		t.Fatalf("a removed lease clears the request: %v", l)
	}
}

// GET /v1/wait returns at once for a newer generation, wakes on a request
// and times out otherwise.
func TestWaitLeaseWakesOnRequest(t *testing.T) {
	a := &Agent{}
	a.want.granted(map[int64]int64{5: 100}, nil, map[int64]int64{5: 0})
	t0 := time.Now()
	r := a.WaitLease(context.Background(), 0, 50*time.Millisecond)
	if r.Gen != 0 || time.Since(t0) < 40*time.Millisecond {
		t.Fatalf("no request: must time out, got %+v", r)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		a.want.check(map[int64]int64{5: 100}, map[int64]int64{5: 60}, map[int64]int64{5: 1}, nil, nil)
	}()
	t0 = time.Now()
	r = a.WaitLease(context.Background(), 0, 2*time.Second)
	if r.Gen != 1 || len(r.Want) != 1 || time.Since(t0) > time.Second {
		t.Fatalf("must wake on the request: %+v after %v", r, time.Since(t0))
	}
	if r2 := a.WaitLease(context.Background(), 0, time.Second); r2.Gen != 1 {
		t.Fatalf("an older generation returns at once: %+v", r2)
	}
}

// v1.3.0: a user about to run out at its measured rate (soon) asks before
// half of the lease is spent; soon alone does not ask for an idle user.
func TestLeaseWantSoonAsksEarly(t *testing.T) {
	var w leaseWant
	lim := map[int64]int64{7: 1000}
	w.granted(lim, nil, map[int64]int64{7: 0})
	if w.check(lim, map[int64]int64{7: 100}, map[int64]int64{7: 50}, nil, nil) {
		t.Fatal("15 % spent and not about to run out: no request")
	}
	if w.check(lim, map[int64]int64{7: 100}, nil, nil, map[int64]bool{7: true}) {
		t.Fatal("no traffic pending: no request even if marked soon")
	}
	if !w.check(lim, map[int64]int64{7: 100}, map[int64]int64{7: 50}, nil, map[int64]bool{7: true}) {
		t.Fatal("about to run out at its rate: must ask")
	}
	if w.check(lim, map[int64]int64{7: 200}, map[int64]int64{7: 50}, nil, map[int64]bool{7: true}) {
		t.Fatal("asked once per ceiling")
	}
}

// rc.7 (real nodes, 500 Mbit/s): the panel declined the half-spent request,
// the agent never asked again and the user was held and cut 115 MiB before
// the quota. An unanswered request is repeated when it gets more urgent
// (half spent -> runs out soon -> held), once per stage.
func TestLeaseWantAsksAgainWhenMoreUrgent(t *testing.T) {
	var w leaseWant
	w.granted(map[int64]int64{7: 1000}, nil, map[int64]int64{7: 0})
	lim := map[int64]int64{7: 1000}
	if !w.check(lim, map[int64]int64{7: 500}, map[int64]int64{7: 10}, nil, nil) {
		t.Fatal("half spent: request")
	}
	if w.check(lim, map[int64]int64{7: 600}, map[int64]int64{7: 10}, nil, nil) {
		t.Fatal("same stage again: no new generation")
	}
	soon := map[int64]bool{7: true}
	if !w.check(lim, map[int64]int64{7: 850}, map[int64]int64{7: 10}, nil, soon) {
		t.Fatal("unanswered and now running out: ask again")
	}
	if w.check(lim, map[int64]int64{7: 900}, map[int64]int64{7: 10}, nil, soon) {
		t.Fatal("soon asked already: no new generation")
	}
	if !w.check(lim, map[int64]int64{7: 1000}, map[int64]int64{}, map[int64]bool{7: true}, nil) {
		t.Fatal("unanswered and now held: ask again")
	}
	if gen, _, _ := w.snapshot(); gen != 3 {
		t.Fatalf("three requests expected, gen %d", gen)
	}
}
