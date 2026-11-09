package tenant

import "testing"

func TestStore_MultiTenantIsolation(t *testing.T) {
	s := NewStore([]Tenant{
		{ID: "acme", Name: "Acme Corp", Token: "tok-acme"},
		{ID: "globex", Name: "Globex", Token: "tok-globex"},
	})

	if got, ok := s.Resolve("tok-acme"); !ok || got.ID != "acme" {
		t.Fatalf("Resolve(tok-acme) = (%+v, %v), want acme", got, ok)
	}
	if _, ok := s.Resolve("wrong"); ok {
		t.Fatal("Resolve(wrong) = true, want false")
	}
	if _, ok := s.Resolve(""); ok {
		t.Fatal("Resolve(\"\") = true in multi-tenant mode, want false")
	}
}

func TestStore_SingleOpenTenantMode(t *testing.T) {
	s := NewStore([]Tenant{{ID: "dev", Name: "Local Dev", Token: ""}})

	for _, tok := range []string{"", "any-token"} {
		got, ok := s.Resolve(tok)
		if !ok || got.ID != "dev" {
			t.Fatalf("Resolve(%q) in single-open mode = (%+v, %v), want dev", tok, got, ok)
		}
	}
}

func TestStore_ListSortedByID(t *testing.T) {
	s := NewStore([]Tenant{
		{ID: "zebra", Name: "Z", Token: "t3"},
		{ID: "alpha", Name: "A", Token: "t1"},
		{ID: "mid", Name: "M", Token: "t2"},
	})
	listed := s.List()
	if len(listed) != 3 || listed[0].ID != "alpha" || listed[1].ID != "mid" || listed[2].ID != "zebra" {
		t.Fatalf("List() order = %+v, want [alpha mid zebra]", listed)
	}
}
