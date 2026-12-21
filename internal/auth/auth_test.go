package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/kubnid/cli/internal/config"
	"github.com/kubnid/cli/internal/store"
)

// rotatingIssuer behaves like Logto with refresh token rotation: each refresh token works once, and presenting a
// used one revokes the whole grant.
type rotatingIssuer struct {
	mu        sync.Mutex
	current   string
	n         int
	refreshes int
	revoked   bool
}

func (r *rotatingIssuer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch req.URL.Path {
	case "/oidc/token":
		if req.FormValue("grant_type") != "refresh_token" || req.FormValue("client_id") != "cli" {
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid_request"}`)
			return
		}
		if r.revoked || req.FormValue("refresh_token") != r.current {
			r.revoked = true
			w.WriteHeader(400)
			io.WriteString(w, `{"error":"invalid_grant","error_description":"grant revoked"}`)
			return
		}
		time.Sleep(20 * time.Millisecond) // widen the race window
		r.n++
		r.refreshes++
		r.current = fmt.Sprintf("rt%d", r.n)
		claims, _ := json.Marshal(map[string]any{"aud": req.FormValue("resource"), "exp": time.Now().Add(10 * time.Minute).Unix()})
		at := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln"
		json.NewEncoder(w).Encode(map[string]any{"access_token": at, "refresh_token": r.current, "expires_in": 600})
	case "/oidc/token/revocation":
		r.revoked = true
		w.WriteHeader(200)
	default:
		w.WriteHeader(404)
	}
}

func setup(t *testing.T) (*rotatingIssuer, config.Endpoints) {
	t.Helper()
	iss := &rotatingIssuer{current: "rt0"}
	srv := httptest.NewServer(iss)
	t.Cleanup(srv.Close)
	t.Setenv("KUBNID_CONFIG_DIR", t.TempDir())
	t.Setenv("KUBNID_KEYRING", "file")
	t.Setenv("KUBNID_TOKEN", "")
	e := config.Endpoints{Issuer: srv.URL + "/oidc", CLIClient: "cli", AgentClient: "agent"}
	if err := config.WriteState(config.State{Kind: "person", Subject: "u1", Issuer: e.Issuer, Client: "cli"}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(e.Issuer, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(keyRefresh, "rt0"); err != nil {
		t.Fatal(err)
	}
	return iss, e
}

// TestConcurrentRefresh: many commands at once, each with its own session, as parallel processes would be.
// The lock serializes the refreshes: no refresh token is used twice, so the grant survives.
func TestConcurrentRefresh(t *testing.T) {
	iss, e := setup(t)
	resources := []string{"https://a.test/", "https://b.test/", "https://c.test/"}
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := Open(e, io.Discard)
			if err != nil {
				errs <- err
				return
			}
			if _, err := s.AccessToken(context.Background(), resources[i%len(resources)], nil); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if iss.revoked {
		t.Fatal("a refresh token was used twice: the grant was revoked")
	}
	if iss.refreshes != len(resources) {
		t.Fatalf("%d refreshes for %d resources: the cache under the lock was not used", iss.refreshes, len(resources))
	}
}

func TestExpiredSession(t *testing.T) {
	iss, e := setup(t)
	iss.revoked = true
	s, err := Open(e, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AccessToken(context.Background(), "https://a.test/", nil); err != ErrExpired {
		t.Fatalf("got %v, want ErrExpired", err)
	}
}

func TestLogoutRevokesAndErases(t *testing.T) {
	iss, e := setup(t)
	s, err := Open(e, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AccessToken(context.Background(), "https://a.test/", nil); err != nil {
		t.Fatal(err)
	}
	revoked, err := s.Logout(context.Background())
	if err != nil || !revoked {
		t.Fatalf("logout: %v %v", revoked, err)
	}
	if !iss.revoked {
		t.Fatal("the refresh token was not revoked at the issuer")
	}
	keys, _ := s.Store.Keys()
	if len(keys) != 0 {
		t.Fatalf("secrets left: %v", keys)
	}
	s2, _ := Open(e, io.Discard)
	if s2.SignedIn() {
		t.Fatal("still signed in after logout")
	}
}

func TestClaims(t *testing.T) {
	if _, err := Claims("nope"); err == nil {
		t.Fatal("garbage accepted")
	}
	c, err := Claims("e30.eyJzdWIiOiJ4In0.c2ln")
	if err != nil || c["sub"] != "x" {
		t.Fatalf("%v %v", c, err)
	}
}
