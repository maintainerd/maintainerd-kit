package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPrincipalHasScope(t *testing.T) {
	p := &Principal{Scopes: []string{"core:read", "core:admin"}}
	if !p.HasScope("core:admin") || p.HasScope("core:write") {
		t.Fatal("HasScope wrong")
	}
	if !p.HasAnyScope("x", "core:read") || p.HasAnyScope("x", "y") {
		t.Fatal("HasAnyScope wrong")
	}
}

func TestRequireScope(t *testing.T) {
	h := RequireScope("core:admin")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	withScopes := func(s ...string) *http.Request {
		ctx := context.WithValue(context.Background(), ctxKey{}, &Principal{Scopes: s})
		return httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	}

	// has the scope → 200
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withScopes("core:admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("with scope: got %d, want 200", rec.Code)
	}

	// wrong scope → 403
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, withScopes("core:read"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong scope: got %d, want 403", rec.Code)
	}

	// no principal at all → 403
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("no principal: got %d, want 403", rec.Code)
	}
}
