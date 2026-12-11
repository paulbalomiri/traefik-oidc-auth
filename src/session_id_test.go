package src

// The tests of this fork's change: a header's template reads the id of the session as sessionId. A session gets
// its id when its login completes. A token refresh keeps it, and so does a login at the login address of the
// browser that holds the session, where it is of the same subject. Every browser's session has an id of its own.
// A request that brings its own bearer has none. A header whose value comes out empty is taken off the request.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/sevensolutions/traefik-oidc-auth/src/config"
	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
	"github.com/sevensolutions/traefik-oidc-auth/src/session"
)

// sessionIdTest is the plugin as Traefik makes it, between a provider that completes every login and every
// refresh, and an upstream. Its login address is /login. It writes the session's id on two headers: Session-Id
// has the id alone, Session has it behind "id=".
type sessionIdTest struct {
	toa       *TraefikOidcAuth
	subject   string        // whom the provider finds a token to be of
	ended     bool          // the provider finds no token active and refuses a refresh
	refreshes int           // the refreshes the provider was asked for
	upstream  *http.Request // the request the upstream was given last
}

func newSessionIdTest(t *testing.T) *sessionIdTest {
	t.Helper()
	test := &sessionIdTest{subject: "user-1"}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") == "refresh_token" {
			test.refreshes++
			if test.ended {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(&oidc.OidcTokenResponse{
			AccessToken: "access-token", RefreshToken: "refresh-token", TokenType: "Bearer", ExpiresIn: 3600,
		})
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": !test.ended, "sub": test.subject})
	})
	provider := httptest.NewServer(mux)
	t.Cleanup(provider.Close)

	cfg := newTestConfig()
	cfg.Provider.TokenValidation = "Introspection"
	cfg.Provider.TokenRenewalThreshold = 1 // a token is renewed at the end of its hour
	cfg.LoginUri = "/login"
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
		AuthorizationEndpoint: provider.URL + "/authorize",
		TokenEndpoint:         provider.URL + "/token",
		IntrospectionEndpoint: provider.URL + "/introspect",
	}
	return test
}

// login is a login of a browser that brings no session. It answers the cookies the browser is given.
func (test *sessionIdTest) login(t *testing.T) []*http.Cookie {
	t.Helper()
	return test.loginFrom(t, nil, "/login")
}

// loginFrom is a login of the browser that was given these cookies, at this address of the login. It answers
// the cookies the browser is given.
func (test *sessionIdTest) loginFrom(t *testing.T, cookies []*http.Cookie, target string) []*http.Cookie {
	t.Helper()
	return test.finishLogin(t, cookies, test.startLogin(t, requestOf(cookies, target)))
}

// startLogin sends a request to the login address through the plugin. It answers the plugin's response, which
// sends the browser on with the login's state.
func (test *sessionIdTest) startLogin(t *testing.T, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rw := httptest.NewRecorder()
	test.toa.ServeHTTP(rw, req)
	if rw.Code != http.StatusFound {
		t.Fatalf("login status=%d body=%s", rw.Code, rw.Body.String())
	}
	return rw
}

// callback takes the browser that holds these cookies to the callback, with the state a response sends a browser
// on with and with this query beside the state. It answers the callback's response.
func (test *sessionIdTest) callback(t *testing.T, cookies []*http.Cookie, sent *httptest.ResponseRecorder, query string) *httptest.ResponseRecorder {
	t.Helper()
	location, err := url.Parse(sent.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	test.toa.handleCallback(rw, requestOf(cookies, "/oidc/callback?"+query+"&state="+url.QueryEscape(location.Query().Get("state"))))
	return rw
}

// finishLogin completes, at the callback, the login a response sends the browser that holds these cookies to the
// provider with. It answers the cookies the browser holds then.
func (test *sessionIdTest) finishLogin(t *testing.T, cookies []*http.Cookie, started *httptest.ResponseRecorder) []*http.Cookie {
	t.Helper()
	cookies = cookiesAfter(cookies, started)
	rw := test.callback(t, cookies, started, "code=abc")
	if rw.Code != http.StatusFound {
		t.Fatalf("callback status=%d body=%s", rw.Code, rw.Body.String())
	}
	return cookiesAfter(cookies, rw)
}

// A browser is the cookies it holds: its session, and the binding the plugin gives it for a login. cookiesAfter
// answers the ones it holds after a response: the ones it held, with the ones the response gives it in the
// place of those of their names.
func cookiesAfter(cookies []*http.Cookie, rw *httptest.ResponseRecorder) []*http.Cookie {
	for _, cookie := range rw.Result().Cookies() {
		cookies = cookiesWithout(cookies, cookie.Name)
		if cookie.MaxAge >= 0 {
			cookies = append(cookies, cookie)
		}
	}
	return cookies
}

// cookiesWithout answers the cookies a browser holds, less the one of this name.
func cookiesWithout(cookies []*http.Cookie, name string) []*http.Cookie {
	held := []*http.Cookie{}
	for _, cookie := range cookies {
		if cookie.Name != name {
			held = append(held, cookie)
		}
	}
	return held
}

// A request to a path of the browser that holds these cookies.
func requestOf(cookies []*http.Cookie, target string) *http.Request {
	req := requestTo(target)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	return req
}

// session answers the session of the browser that holds these cookies, as its cookie keeps it.
func (test *sessionIdTest) session(t *testing.T, cookies []*http.Cookie) *session.SessionState {
	t.Helper()
	kept := test.toa.heldSession(requestOf(cookies, "/page"))
	if kept == nil {
		t.Fatal("the browser holds no session")
	}
	return kept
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
// Session-Id the upstream is given.
func (test *sessionIdTest) sessionId(t *testing.T, cookies []*http.Cookie) string {
	t.Helper()
	test.serve(t, requestOf(cookies, "/page"))
	got := test.upstream.Header.Get("Session-Id")
	if got == "" {
		t.Fatal("the upstream is given no Session-Id")
	}
	return got
}

func TestSessionId_AHeadersTemplateReadsTheIdOfTheSession(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	kept := test.session(t, cookies)

	test.serve(t, requestOf(cookies, "/page"))

	if got := test.upstream.Header.Get("Session-Id"); got == "" || got != kept.Id {
		t.Fatalf("the upstream is given the Session-Id %q, expected the id of the session, %q", got, kept.Id)
	}
}

func TestSessionId_ATokenRefreshKeepsIt(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	test.toa.Config.Provider.TokenRenewalThreshold = 0 // the next request renews the token
	rw := test.serve(t, requestOf(cookies, "/page"))
	refreshing := test.upstream.Header.Get("Session-Id")
	test.toa.Config.Provider.TokenRenewalThreshold = 1
	after := test.sessionId(t, rw.Result().Cookies())

	if test.refreshes != 1 {
		t.Fatalf("the provider was asked for %d refreshes, expected one", test.refreshes)
	}
	if refreshing != before || after != before {
		t.Fatalf("the session's id was %q, %q with the refresh and %q after it, expected the same", before, refreshing, after)
	}
}

func TestSessionId_ALoginOfTheBrowserThatBringsTheSessionKeepsIt(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	after := test.sessionId(t, test.loginFrom(t, cookies, "/login"))

	if after != before {
		t.Fatalf("the session's id is %q after the login, expected the one from before it, %q", after, before)
	}
}

// The callback passes a login on where the login goes through it first, because it is on another host, and where
// it starts the login anew: the provider's own login had expired, or the browser no longer holds the binding the
// login was started with. The browser brings its session there.
func TestSessionId_ALoginTheCallbackPassesOnKeepsIt(t *testing.T) {
	cases := []struct {
		name               string
		throughTheCallback bool // the callback is on another host
		lostBinding        bool // the browser no longer holds the binding the login was started with
		atTheCallback      string
	}{
		{name: "it goes through the callback first", throughTheCallback: true},
		{name: "the provider's login had expired", atTheCallback: "error=temporarily_unavailable&error_description=authentication_expired"},
		{name: "the browser lost the binding", lostBinding: true, atTheCallback: "code=abc"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			test := newSessionIdTest(t)
			cookies := test.login(t)
			before := test.sessionId(t, cookies)
			if tc.throughTheCallback {
				test.toa.CallbackURL = &url.URL{Scheme: "https", Host: "auth.example.com", Path: "/oidc/callback"}
			}

			started := test.startLogin(t, requestOf(cookies, "/login"))
			if tc.lostBinding {
				cookies = cookiesWithout(cookies, getBrowserBindingCookieName(test.toa.Config))
			}
			passedOn := test.callback(t, cookies, started, tc.atTheCallback)
			after := test.sessionId(t, test.finishLogin(t, cookies, passedOn))

			if after != before {
				t.Fatalf("the session's id is %q after the login, expected the one from before it, %q", after, before)
			}
		})
	}
}

// Two browsers of one subject have a session each, with an id and scopes of its own. A step-up in one of them is
// that one's alone: it keeps its id and adds to its scopes, and the other's session stays as it was, to step up
// on its own.
func TestSessionId_TwoBrowsersOfOneSubjectStepUpEachOnItsOwn(t *testing.T) {
	test := newStepUpTest(t)
	first := test.loginFrom(t, nil, "/login?scope=billing")
	second := test.loginFrom(t, nil, "/login?scope=reports")
	firstId, secondId := test.sessionId(t, first), test.sessionId(t, second)
	if firstId == secondId {
		t.Fatalf("the two browsers' sessions have the one id %q", firstId)
	}
	expect := func(browser string, cookies []*http.Cookie, id string, scopes string) {
		t.Helper()
		if got := test.sessionId(t, cookies); got != id {
			t.Fatalf("the %s browser's session has the id %q, expected its own, %q", browser, got, id)
		}
		if got := test.session(t, cookies).Scopes; got != scopes {
			t.Fatalf("the %s browser's session was asked with %q, expected %q", browser, got, scopes)
		}
	}

	first = test.loginFrom(t, first, "/login?scope=admin.cluster")

	expect("first", first, firstId, "openid admin.cluster billing")
	expect("second", second, secondId, "openid reports")

	second = test.loginFrom(t, second, "/login?scope=admin.cluster")

	expect("second", second, secondId, "openid admin.cluster reports")
	expect("first", first, firstId, "openid admin.cluster billing")
}

// A login keeps the id of a session only in the browser that holds the session. Where another browser of the
// same subject takes a login over from the one that started it, its session gets an id of its own, whether that
// browser has a session of its own or none.
func TestSessionId_ALoginAnotherBrowserTakesOverMakesANewOne(t *testing.T) {
	cases := []struct {
		name               string
		throughTheCallback bool
		atTheCallback      string
	}{
		{name: "at the callback the login goes through first", throughTheCallback: true},
		{name: "where the provider's login had expired", atTheCallback: "error=temporarily_unavailable&error_description=authentication_expired"},
		{name: "with the provider's answer", atTheCallback: "code=abc"},
	}
	others := []struct {
		name     string
		loggedIn bool
	}{
		{name: "a browser with a session of its own", loggedIn: true},
		{name: "a browser without a session"},
	}

	for _, tc := range cases {
		for _, another := range others {
			t.Run(tc.name+"/"+another.name, func(t *testing.T) {
				test := newSessionIdTest(t)
				cookies := test.login(t)
				before := test.sessionId(t, cookies)
				var other []*http.Cookie
				if another.loggedIn {
					other = test.login(t)
				}
				if tc.throughTheCallback {
					test.toa.CallbackURL = &url.URL{Scheme: "https", Host: "auth.example.com", Path: "/oidc/callback"}
				}

				started := test.startLogin(t, requestOf(cookies, "/login"))
				passedOn := test.callback(t, other, started, tc.atTheCallback)
				after := test.sessionId(t, test.finishLogin(t, other, passedOn))

				if after == before {
					t.Fatalf("the other browser's session has the id of the first one's, %q", before)
				}
			})
		}
	}
}

// A browser that has let go of its session by the time its login completes, as by a logout, gets a session with a
// new id: a session that is logged out leaves its id to no later one.
func TestSessionId_ALoginThatCompletesWithoutTheSessionMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	started := test.startLogin(t, requestOf(cookies, "/login"))
	cookies = cookiesWithout(cookies, getSessionCookieName(test.toa.Config))
	after := test.sessionId(t, test.finishLogin(t, cookies, started))

	if after == before {
		t.Fatalf("the session has the id of the one the browser had let go of, %q", before)
	}
}

// A browser brings no session to its first login, and none after a logout.
func TestSessionId_ALoginOfABrowserThatBringsNoSessionMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)

	first := test.sessionId(t, test.login(t))
	second := test.sessionId(t, test.login(t))

	if second == first {
		t.Fatalf("the second login's session has the id of the first, %q", first)
	}
}

func TestSessionId_ALoginOfAnotherSubjectMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	started := test.startLogin(t, requestOf(cookies, "/login"))
	test.subject = "user-2"
	after := test.sessionId(t, test.finishLogin(t, cookies, started))

	if after == before {
		t.Fatalf("the session of another subject has the id of the one before it, %q", before)
	}
}

// Where the provider names no subject, nothing shows the two logins to be of the same one.
func TestSessionId_ALoginWithoutASubjectMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)
	test.subject = ""
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	after := test.sessionId(t, test.loginFrom(t, cookies, "/login"))

	if after == before {
		t.Fatalf("the session has the id of the one before it, %q", before)
	}
}

// A session is at its end where the provider finds its token no longer active and renews nothing for it.
func TestSessionId_ALoginAfterTheEndOfTheSessionMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)
	before := test.sessionId(t, cookies)

	test.ended = true
	started := test.startLogin(t, requestOf(cookies, "/login"))
	test.ended = false
	after := test.sessionId(t, test.finishLogin(t, cookies, started))

	if after == before {
		t.Fatalf("the session has the id of the one that was at its end, %q", before)
	}
}

// A bearer is no session of the browser: the login makes a session with an id of its own.
func TestSessionId_ALoginOfARequestThatBringsItsOwnBearerMakesANewOne(t *testing.T) {
	test := newSessionIdTest(t)
	req := requestTo("/login")
	req.Header.Set("Authorization", "Bearer access-token")

	started := test.startLogin(t, req)
	test.sessionId(t, test.finishLogin(t, nil, started))
}

// The tokens a login request had renewed are the session's from then on, whether the login completes or not.
func TestSessionId_ALoginRequestThatRenewsTheTokensOfTheSessionStoresThem(t *testing.T) {
	test := newSessionIdTest(t)
	cookies := test.login(t)

	test.toa.Config.Provider.TokenRenewalThreshold = 0 // the next request renews the token
	started := test.startLogin(t, requestOf(cookies, "/login"))

	if test.refreshes != 1 {
		t.Fatalf("the provider was asked for %d refreshes, expected one", test.refreshes)
	}
	if findCookie(started, getSessionCookieName(test.toa.Config)) == nil {
		t.Fatal("the browser is given no session cookie with the login request's response")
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
