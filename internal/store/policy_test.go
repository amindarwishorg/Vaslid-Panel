package store

import (
	"context"
	"testing"
)

// A deleted user's policy rows go with it, so the panel learns of its leases
// on the nodes only from their counters: MissingUsers finds those ids.
func TestMissingUsers(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a, err := s.CreateUser(ctx, UserInput{Username: "keep1"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateUser(ctx, UserInput{Username: "gone1"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteUsers(ctx, []int64{b.ID}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	ids := []int64{a.ID, b.ID, 99999}
	for i := 0; i < 1200; i++ { // more than one chunk
		ids = append(ids, a.ID)
	}
	got, err := s.MissingUsers(ctx, ids)
	if err != nil || len(got) != 2 || got[0] != b.ID || got[1] != 99999 {
		t.Fatalf("missing %v (%v), want [%d 99999]", got, err, b.ID)
	}
}
