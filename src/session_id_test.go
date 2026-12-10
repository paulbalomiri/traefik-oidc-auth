package src

// The tests of this fork's change: a header's template reads the id of the session as sessionId. A session gets
// its id when its login completes, and a token refresh keeps it. A request that brings its own bearer has none.
// A header whose value comes out empty is taken off the request.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sevensolutions/traefik-oidc-auth/src/config"
	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
)

// sessionIdTest is the plugin as Traefik makes it, between a provider that completes every login and every
// refresh, and an upstream. It writes the session's id on two headers: Session-Id has the id alone, Session has
// it behind "id=".
type sessionIdTest struct {
	toa       *TraefikOidcAuth
	refreshes int           // the refreshes the provider has answered
	upstream  *http.Request // the request the upstream was given last
}

func newSessionIdTest(t *testing.T) *sessionIdTest {
	t.Helper()
	test := &sessionIdTest{}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") == "refresh_token" {
			test.refreshes++
		}
		_ = json.NewEncoder(w).Encode(&oidc.OidcTokenResponse{
			AccessToken: "access-token", RefreshToken: "refresh-token", TokenType: "Bearer", ExpiresIn: 3600,
		})
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": true, "sub": "user-1"})
	})
	provider := httptest.NewServer(mux)
	t.Cleanup(provider.Close)

	cfg := newTestConfig()
	cfg.Provider.TokenValidation = "Introspection"
	cfg.Provider.TokenRenewalThreshold = 1 // a token is renewed at the end of its hour
	cfg.AuthorizationHeader.Name = "Authorization"
	cfg.AuthorizationCookie.Name = "Token"
	cfg.Headers = []config.HeaderConfig{
		{Name: "Session-Id", Value: "{{ .sessionId }}"},
		{Name: "Session", Value: "id={{ .sessionId }}"},
	}
	upstream := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) { test.upstream = req })
	handler, err := New(context.Background(), upstream, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	test.toa = handler.(*TraefikOidcAuth)
	test.toa.DiscoveryDocument = &oidc.OidcDiscovery{
		TokenEndpoint:         provider.URL + "/token",
		IntrospectionEndpoint: provider.URL + "/introspect",
	}
	return test
}

// login completes a login at the callback. It answers the cookies the browser is given.
func (test *sessionIdTest) login(t *testing.T) []*http.Cookie {
	t.Helper()
	state := &oidc.OidcState{Action: "Login", RedirectUrl: "https://app.example.com/page"}
	rw := callbackWithState(t, test.toa, state, "code=abc", "")
	if rw.Code != http.StatusFound {
		t.Fatalf("callback status=%d body=%s", rw.Code, rw.Body.String())
	}
	return rw.Result().Cookies()
}

// A request of the browser that was given these cookies.
func requestWith(cookies []*http.Cookie) *http.Request {
	req := requestTo("/page")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	return req
}

// serve sends a request through the plugin to the upstream.
func (test *sessionIdTest) serve(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	test.upstream = nil
	rw := httptest.NewRecorder()
	test.toa.ServeHTTP(rw, req)
	if test.upstream == nil {
		t.Fatalf("the request did not reach the upstream: status=%d body=%s", rw.Code, rw.Body.String())
	}
	return rw
}

// sessionId sends a request of the browser that was given these cookies through the plugin. It answers the
// Session-Id the upstream is given, and the plugin's response.
func (test *sessionIdTest) sessionId(t *testing.T, cookies []*http.Cookie) (string, *httptest.ResponseRecorder) {
	t.Helper()
	rw := test.serve(t, requestWith(cookies))
	got := test.upstream.Header.Get("Session-Id")
	if got == "" {
		t.Fatal("the upstream is given no Session-Id")
	}
	return got, rw
}

func TestSessionId_AHeadersTemplateReadsTheIdOfTheSession(t *testing.T) {
	test := newSessionIdTest(t)
	req := requestWith(test.login(t))
	ticket, err := readChunkedCookie(req, getSessionCookieName(test.toa.Config))
	if err != nil {
		t.Fatal(err)
	}
	session, err := test.toa.SessionStorage.TryGetSession(test.toa.logger, test.toa.Config, ticket)
	if err != nil {
		t.Fatal(err)
	}

	test.serve(t, req)

	if got := test.upstream.Header.Get("Session-Id"); got == "" || got != session.Id {
		t.Fatalf("the upstream is given the Session-Id %q, expected the id of the session, %q", got, session.Id)
	}
}

func TestSessionId_ATokenRefreshKeepsIt(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before, _ := test.sessionId(t, cookies)

	test.toa.Config.Provider.TokenRenewalThreshold = 0 // the next request renews the token
	refreshing, rw := test.sessionId(t, cookies)
	test.toa.Config.Provider.TokenRenewalThreshold = 1
	after, _ := test.sessionId(t, rw.Result().Cookies())

	if test.refreshes != 1 {
		t.Fatalf("the provider answered %d refreshes, expected one", test.refreshes)
	}
	if refreshing != before || after != before {
		t.Fatalf("the session's id was %q, %q with the refresh and %q after it, expected the same", before, refreshing, after)
	}
}

func TestSessionId_ANewLoginMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)

	first, _ := test.sessionId(t, test.login(t))
	second, _ := test.sessionId(t, test.login(t))

	if second == first {
		t.Fatalf("the second login's session has the id of the first, %q", first)
	}
}

func TestSessionId_IsEmptyForARequestThatBringsItsOwnBearer(t *testing.T) {
	cases := []struct {
		name  string
		bring func(req *http.Request)
	}{
		{name: "AuthorizationHeader", bring: func(req *http.Request) { req.Header.Set("Authorization", "Bearer access-token") }},
		{name: "AuthorizationCookie", bring: func(req *http.Request) { req.AddCookie(&http.Cookie{Name: "Token", Value: "access-token"}) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test := newSessionIdTest(t)
			req := requestTo("/page")
			tc.bring(req)

			test.serve(t, req)

			if got := test.upstream.Header.Get("Session"); got != "id=" {
				t.Fatalf("the upstream is given the Session %q, expected an empty id", got)
			}
		})
	}
}

// A request that brings its own bearer has no Session-Id behind the plugin, whatever it came with.
func TestAttachHeaders_AHeaderWhoseValueComesOutEmptyIsTakenOffTheRequest(t *testing.T) {
	test := newSessionIdTest(t)
	req := requestTo("/page")
	req.Header.Set("Authorization", "Bearer access-token")
	req.Header.Set("Session-Id", "the-callers-own")

	test.serve(t, req)

	if got, ok := test.upstream.Header["Session-Id"]; ok {
		t.Fatalf("the upstream is given the Session-Id %q, expected none", got)
	}
}
