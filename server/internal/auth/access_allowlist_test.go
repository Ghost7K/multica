package auth

import (
	"context"
	"errors"
	"testing"
)

func TestParseAccessAllowlist(t *testing.T) {
	empty, err := ParseAccessAllowlist(" , ", nil)
	if err != nil || empty != nil {
		t.Fatalf("blank list must disable the gate, got %v, %v", empty, err)
	}
	for _, bad := range []string{
		"devv.ai", "@devv.ai", "*@", "a*@devv.ai", "*@*.devv.ai", "a@b@c.com", "*",
		// Typos inside an otherwise well-formed entry must not start an
		// instance that then refuses everyone.
		"*@dev v.ai", "*@devv..ai", "*@.devv.ai", "*@devv.ai.", "*@-devv.ai", "*@devv_ai.com",
		"al ice@devv.ai", "alice@dev v.ai", "alice@devv,ai", "Alice <alice@devv.ai>", `"a b"@devv.ai`,
	} {
		if _, err := ParseAccessAllowlist("ok@devv.ai,"+bad, nil); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
	for _, good := range []string{"*@devv.ai", "*@sub.devv.ai", "*@xn--bcher-kva.example", "first.last+tag@devv.ai", "o'brien@devv.ai", "admin@localhost"} {
		if _, err := ParseAccessAllowlist(good, nil); err != nil {
			t.Errorf("expected %q to be accepted, got %v", good, err)
		}
	}
}

func TestAccessAllowlistAllowsEmail(t *testing.T) {
	a, err := ParseAccessAllowlist(" *@Devv.ai , xxx@google.com ", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"alice@devv.ai":      true,
		" BOB@DEVV.AI ":      true,
		"xxx@google.com":     true,
		"XXX@Google.com":     true,
		"yyy@google.com":     false,
		"alice@sub.devv.ai":  false,
		"alice@devv.ai.evil": false,
		"devv.ai":            false,
		"":                   false,
	}
	for email, want := range cases {
		if got := a.AllowsEmail(email); got != want {
			t.Errorf("AllowsEmail(%q) = %t, want %t", email, got, want)
		}
	}
	var none *AccessAllowlist
	if !none.AllowsEmail("anyone@anywhere.com") {
		t.Fatal("a nil allowlist must allow everyone")
	}
}

func TestCheckUserAccess(t *testing.T) {
	t.Cleanup(func() { SetAccessAllowlist(nil) })

	if err := CheckUserAccess(context.Background(), "u1", ""); err != nil {
		t.Fatalf("no allowlist must allow everyone, got %v", err)
	}

	lookups := map[string]int{}
	lookupErr := errors.New("db down")
	failing := true
	a, err := ParseAccessAllowlist("*@devv.ai", func(_ context.Context, userID string) (string, error) {
		lookups[userID]++
		switch userID {
		case "flaky":
			if failing {
				return "", lookupErr
			}
			return "ok@devv.ai", nil
		case "in":
			return "member@devv.ai", nil
		case "out":
			return "member@other.com", nil
		}
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	SetAccessAllowlist(a)
	ctx := context.Background()

	if err := CheckUserAccess(ctx, "jwt-user", "member@devv.ai"); err != nil {
		t.Fatalf("email claim in list must pass, got %v", err)
	}
	if err := CheckUserAccess(ctx, "jwt-user", "member@other.com"); !errors.Is(err, ErrAccessNotAllowed) {
		t.Fatalf("email claim outside list must be denied, got %v", err)
	}
	if lookups["jwt-user"] != 0 {
		t.Fatal("a credential carrying an email must not trigger a lookup")
	}

	for range 2 {
		if err := CheckUserAccess(ctx, "in", ""); err != nil {
			t.Fatalf("listed user must pass, got %v", err)
		}
		if err := CheckUserAccess(ctx, "out", ""); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("unlisted user must be denied, got %v", err)
		}
	}
	if lookups["in"] != 1 || lookups["out"] != 1 {
		t.Fatalf("decisions must be cached per user, lookups=%v", lookups)
	}
	if err := CheckUserAccess(ctx, "deleted", ""); !errors.Is(err, ErrAccessNotAllowed) {
		t.Fatalf("missing user must be denied, got %v", err)
	}

	if err := CheckUserAccess(ctx, "flaky", ""); !errors.Is(err, lookupErr) {
		t.Fatalf("lookup failure must surface, got %v", err)
	}
	failing = false
	if err := CheckUserAccess(ctx, "flaky", ""); err != nil {
		t.Fatalf("lookup failures must not be cached, got %v", err)
	}
}

func TestCheckAccountAccess(t *testing.T) {
	t.Cleanup(func() { SetAccessAllowlist(nil) })
	ctx := context.Background()

	var disabledID string
	for id := range temporarilyDisabledUserIDs {
		disabledID = id
		break
	}
	var disabledEmail string
	for email := range temporarilyDisabledUserEmails {
		disabledEmail = email
		break
	}

	if err := CheckAccountAccess(ctx, disabledID, ""); !errors.Is(err, ErrTemporarilyDisabledUser) {
		t.Fatalf("disabled user ID without allowlist must be denied, got %v", err)
	}
	if err := CheckAccountAccess(ctx, "other-user", disabledEmail); !errors.Is(err, ErrTemporarilyDisabledUser) {
		t.Fatalf("disabled user email without allowlist must be denied, got %v", err)
	}

	lookupErr := errors.New("db down")
	a, err := ParseAccessAllowlist("*@devv.ai", func(_ context.Context, userID string) (string, error) {
		switch userID {
		case "in":
			return "member@devv.ai", nil
		case "out":
			return "member@other.com", nil
		case "flaky":
			return "", lookupErr
		}
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	SetAccessAllowlist(a)

	if err := CheckAccountAccess(ctx, disabledID, "member@devv.ai"); !errors.Is(err, ErrTemporarilyDisabledUser) {
		t.Fatalf("disabled user must stay denied even with listed email, got %v", err)
	}
	if err := CheckAccountAccess(ctx, "in", ""); err != nil {
		t.Fatalf("listed active user must pass, got %v", err)
	}
	if err := CheckAccountAccess(ctx, "out", ""); !errors.Is(err, ErrAccessNotAllowed) {
		t.Fatalf("unlisted user must be denied, got %v", err)
	}
	if err := CheckAccountAccess(ctx, "flaky", ""); !errors.Is(err, lookupErr) {
		t.Fatalf("lookup failure must surface, got %v", err)
	}
}

func TestCheckUserAccessStaff(t *testing.T) {
	t.Cleanup(func() { SetAccessAllowlist(nil) })
	ctx := context.Background()

	staff := map[string]bool{"staff-user": true}
	calls := map[string]int{}
	failing := false
	newList := func(withStaff bool) *AccessAllowlist {
		a, err := ParseAccessAllowlist("*@devv.ai", func(_ context.Context, userID string) (string, error) {
			return "member@other.com", nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if withStaff {
			a.SetStaffLookup(func(_ context.Context, userID string) (bool, error) {
				calls[userID]++
				if failing {
					return false, errors.New("db down")
				}
				return staff[userID], nil
			})
		}
		return a
	}

	t.Run("staff passes with and without an email claim", func(t *testing.T) {
		SetAccessAllowlist(newList(true))
		if err := CheckUserAccess(ctx, "staff-user", "boss@other.com"); err != nil {
			t.Fatalf("staff with email claim: %v", err)
		}
		if err := CheckUserAccess(ctx, "staff-user", ""); err != nil {
			t.Fatalf("staff by user id: %v", err)
		}
		if err := CheckAccountAccess(ctx, "staff-user", ""); err != nil {
			t.Fatalf("staff through CheckAccountAccess: %v", err)
		}
	})

	t.Run("non-staff is still refused", func(t *testing.T) {
		SetAccessAllowlist(newList(true))
		if err := CheckUserAccess(ctx, "other-user", "x@other.com"); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("got %v", err)
		}
		if err := CheckUserAccess(ctx, "other-user", ""); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("listed users never hit the staff lookup", func(t *testing.T) {
		SetAccessAllowlist(newList(true))
		before := calls["listed"]
		if err := CheckUserAccess(ctx, "listed", "a@devv.ai"); err != nil {
			t.Fatal(err)
		}
		if calls["listed"] != before {
			t.Fatal("staff lookup must only run for users the list refuses")
		}
	})

	t.Run("without a staff lookup nothing changes", func(t *testing.T) {
		SetAccessAllowlist(newList(false))
		if err := CheckUserAccess(ctx, "staff-user", "boss@other.com"); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("got %v", err)
		}
		if err := CheckUserAccess(ctx, "staff-user", ""); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("revoked status takes effect after the cache window", func(t *testing.T) {
		old := staffDecisionTTL
		t.Cleanup(func() { staffDecisionTTL = old })
		SetAccessAllowlist(newList(true))
		if err := CheckUserAccess(ctx, "staff-user", ""); err != nil {
			t.Fatal(err)
		}
		staff["staff-user"] = false
		t.Cleanup(func() { staff["staff-user"] = true })
		if err := CheckUserAccess(ctx, "staff-user", ""); err != nil {
			t.Fatal("decision must be reused within the window")
		}
		staffDecisionTTL = 0
		if err := CheckUserAccess(ctx, "staff-user", ""); !errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("revoked staff must be refused, got %v", err)
		}
	})

	t.Run("lookup failures surface and are not cached", func(t *testing.T) {
		SetAccessAllowlist(newList(true))
		failing = true
		err := CheckUserAccess(ctx, "staff-user", "")
		if err == nil || errors.Is(err, ErrAccessNotAllowed) {
			t.Fatalf("want a lookup error, got %v", err)
		}
		failing = false
		if err := CheckUserAccess(ctx, "staff-user", ""); err != nil {
			t.Fatalf("failure must not be cached: %v", err)
		}
	})
}
