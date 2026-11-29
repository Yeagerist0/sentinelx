package main

import "testing"

func TestParseTenants_MultiTenant(t *testing.T) {
	store, err := parseTenants("acme:Acme Corp:tok-1,globex:Globex:tok-2", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(store.List()) != 2 {
		t.Fatalf("got %d tenants, want 2", len(store.List()))
	}
	if got, ok := store.Resolve("tok-2"); !ok || got.ID != "globex" {
		t.Fatalf("Resolve(tok-2) = (%+v, %v), want globex", got, ok)
	}
}

func TestParseTenants_RejectsBadConfigs(t *testing.T) {
	cases := []string{
		"missing-colons",
		"a:Name:",
		" a:Name:tok",
		"a:Name:tok ",
		"a:A:tok1,a:B:tok2",
		"a:A:same,b:B:same",
	}
	for _, raw := range cases {
		if _, err := parseTenants(raw, ""); err == nil {
			t.Errorf("parseTenants(%q) = nil, want error", raw)
		}
	}
}

func TestParseTenants_FallbackLegacyToken(t *testing.T) {
	store, err := parseTenants("", "legacy-secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := store.Resolve("legacy-secret"); !ok {
		t.Fatal("legacy token did not resolve")
	}
	if _, ok := store.Resolve("wrong"); ok {
		t.Fatal("wrong token should not resolve when legacyToken is set")
	}
}
