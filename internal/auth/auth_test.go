package auth

import (
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(h, "wrong password!") {
		t.Fatal("wrong password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("garbage hash accepted")
	}
}

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 test vector (SHA1, secret "12345678901234567890").
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("code=%s err=%v", code, err)
	}
	if !VerifyTOTP(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("verify failed")
	}
	if !VerifyTOTP(secret, "287082", time.Unix(89, 0)) {
		t.Fatal("one step skew should be accepted")
	}
	if VerifyTOTP(secret, "287082", time.Unix(200, 0)) {
		t.Fatal("stale code accepted")
	}
	if VerifyTOTP(secret, "12345", time.Unix(59, 0)) {
		t.Fatal("short code accepted")
	}
}

func TestRBAC(t *testing.T) {
	m, err := ParsePermissions(`["users","nodes"]`)
	if err != nil {
		t.Fatal(err)
	}
	p := &Principal{Perms: m}
	if !p.Can(PermUsers) || !p.Can(PermNodes) || p.Can(PermSettings) {
		t.Fatal("permission mismatch")
	}
	if _, err := ParsePermissions(`["root"]`); err == nil {
		t.Fatal("unknown permission accepted")
	}
	owner := &Principal{Owner: true}
	for _, pp := range AllPermissions {
		if !owner.Can(pp) {
			t.Fatal("owner must have all permissions")
		}
	}
	var nilP *Principal
	if nilP.Can(PermUsers) {
		t.Fatal("nil principal")
	}
	if EncodePermissions(m) != `["users","nodes"]` {
		t.Fatal(EncodePermissions(m))
	}
}
