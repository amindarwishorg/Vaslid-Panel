package store

import (
	"context"
	"sync"
	"testing"
)

// Concurrent "refresh all" and per-user retries each get their own revision
// and none is lost (security review v1.8.0 L3).
func TestAppRefreshRevisionConcurrent(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, UserInput{Username: "refresh_race", DeviceLimit: 3}, 0)
	if err != nil {
		t.Fatal(err)
	}
	const workers, each = 8, 10
	var mu sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				var rev int64
				if (w+i)%2 == 0 {
					r, err := s.RequestAppRefresh(ctx, 0)
					if err != nil {
						t.Error(err)
						return
					}
					rev = r.Rev
				} else {
					// no app device: an error, but the revision is still taken
					s.RequestUserAppRefresh(ctx, u.ID)
					continue
				}
				mu.Lock()
				if seen[rev] {
					t.Errorf("revision %d handed out twice", rev)
				}
				seen[rev] = true
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if got := s.AppRefreshRevision(ctx); got.Seq != workers*each {
		t.Fatalf("sequence %d after %d requests: updates were lost", got.Seq, workers*each)
	}
}
