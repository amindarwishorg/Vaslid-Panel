package store

import (
	"context"
	"errors"
	"testing"
)

// Pre-releases share the final version's code (1.1.0-rc.3 = 1.1.0 =
// 1001000). Real finding (v1.4.0 test panel): the final 1.1.0 could not be
// uploaded while 1.1.0-rc.3 was there (and the active one cannot be
// deleted). The final release now replaces its own pre-release in place,
// keeping the active flag; any other duplicate code is still refused.
func TestFinalReleaseReplacesItsPrerelease(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	rel := func(name, sha string) *AppRelease {
		return &AppRelease{VersionName: name, VersionCode: 1001000, Flavor: "direct", SHA256: sha, Size: 1, SignerSHA256: "signer", FileName: sha + ".apk"}
	}
	rc := rel("1.1.0-rc.3", "aa")
	if err := s.AddAppRelease(ctx, rc); err != nil {
		t.Fatal(err)
	}
	if err := s.ActivateAppRelease(ctx, rc.ID, false); err != nil {
		t.Fatal(err)
	}
	final := rel("1.1.0", "bb")
	if err := s.AddAppRelease(ctx, final); err != nil {
		t.Fatalf("final release refused: %v", err)
	}
	if final.ID != rc.ID {
		t.Fatal("the pre-release row was not replaced")
	}
	cur, err := s.ActiveAppRelease(ctx, "direct")
	if err != nil || cur.VersionName != "1.1.0" || cur.SHA256 != "bb" {
		t.Fatalf("active release: %+v %v", cur, err)
	}
	// the same final again, an older pre-release, or another final: refused
	for _, name := range []string{"1.1.0", "1.1.0-rc.4", "1.1.1"} {
		if err := s.AddAppRelease(ctx, rel(name, "cc")); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s with an existing code: %v", name, err)
		}
	}
	if list, _ := s.ListAppReleases(ctx); len(list) != 1 {
		t.Fatalf("releases: %d", len(list))
	}
}
