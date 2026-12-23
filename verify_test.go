package traefik_webhook_verify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const secret = "0123456789abcdef0123456789abcdef"

func sign(key, text string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(text))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// app answers with what reached it.
type app struct {
	calls    int
	body     string
	verified string
	length   int64
}

func (a *app) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	a.calls++
	body, _ := io.ReadAll(req.Body)
	a.body, a.verified, a.length = string(body), req.Header.Get(verifiedHeader), req.ContentLength
	rw.WriteHeader(http.StatusNoContent)
}

func build(t *testing.T, change func(*Config)) (*app, http.Handler) {
	t.Helper()
	config := CreateConfig()
	config.Secrets = []string{secret}
	if change != nil {
		change(config)
	}
	next := &app{}
	handler, err := New(context.Background(), next, config, "test")
	if err != nil {
		t.Fatal(err)
	}
	return next, handler
}

func send(handler http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestMetaSignature(t *testing.T) {
	body := `{"object":"whatsapp_business_account","entry":[{"id":"1","text":"\u0645\u0631\u062d\u0628\u0627"}]}`
	cases := []struct {
		name, signature string
		status          int
	}{
		{"right", sign(secret, body), http.StatusNoContent},
		{"right, capital letters", "sha256=" + strings.ToUpper(strings.TrimPrefix(sign(secret, body), "sha256=")), http.StatusNoContent},
		{"other key", sign("another key", body), http.StatusUnauthorized},
		{"other body", sign(secret, body+" "), http.StatusUnauthorized},
		{"no prefix", strings.TrimPrefix(sign(secret, body), "sha256="), http.StatusUnauthorized},
		{"cut short", sign(secret, body)[:40], http.StatusUnauthorized},
		{"only the prefix", "sha256=", http.StatusUnauthorized},
		{"not hex", "sha256=zz", http.StatusUnauthorized},
		{"missing", "", http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			next, handler := build(t, nil)
			headers := map[string]string{}
			if c.signature != "" {
				headers["X-Hub-Signature-256"] = c.signature
			}
			rec := send(handler, http.MethodPost, "/webhook", body, headers)
			if rec.Code != c.status {
				t.Fatalf("status %d, want %d", rec.Code, c.status)
			}
			if c.status != http.StatusNoContent {
				if next.calls != 0 {
					t.Fatal("a refused request reached the application")
				}
				return
			}
			if next.body != body || next.length != int64(len(body)) || next.verified != "meta" {
				t.Fatalf("the application got %q (%d bytes, %q)", next.body, next.length, next.verified)
			}
		})
	}
}

func TestSecondKeyWhileChanging(t *testing.T) {
	next, handler := build(t, func(c *Config) { c.Secrets = []string{"new key", secret} })
	send(handler, http.MethodPost, "/", "{}", map[string]string{"X-Hub-Signature-256": sign(secret, "{}")})
	send(handler, http.MethodPost, "/", "{}", map[string]string{"X-Hub-Signature-256": sign("new key", "{}")})
	if next.calls != 2 {
		t.Fatalf("%d of 2 requests passed", next.calls)
	}
}

func TestSubscription(t *testing.T) {
	withToken := func(c *Config) { c.VerifyToken = "my token" }
	good := "/webhook?hub.mode=subscribe&hub.verify_token=my+token&hub.challenge=1158201444"

	next, handler := build(t, withToken)
	rec := send(handler, http.MethodGet, good, "", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "1158201444" {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("content type %q", got)
	}
	for _, target := range []string{
		"/webhook",
		"/webhook?hub.mode=subscribe&hub.challenge=1",
		"/webhook?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=1",
		"/webhook?hub.mode=unsubscribe&hub.verify_token=my+token&hub.challenge=1",
	} {
		if rec := send(handler, http.MethodGet, target, "", nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", target, rec.Code)
		}
	}
	if next.calls != 0 {
		t.Fatal("the plugin answers the check itself, the application must not see it")
	}

	next, handler = build(t, nil)
	send(handler, http.MethodGet, good, "", map[string]string{verifiedHeader: "meta"})
	if next.calls != 1 || next.verified != "" {
		t.Fatal("without a verify token the check belongs to the application, unmarked")
	}
}

func TestArabyBotSignature(t *testing.T) {
	now := time.Unix(1798000000, 0)
	body := `{"event":"order.created","store_id":12}`
	stamp := func(shift int64) string { return strconv.FormatInt(now.Unix()+shift, 10) }
	cases := []struct {
		name, time, signature string
		status                int
	}{
		{"fresh", stamp(-10), sign(secret, stamp(-10)+"."+body), http.StatusNoContent},
		{"clock a little behind", stamp(60), sign(secret, stamp(60)+"."+body), http.StatusNoContent},
		{"old", stamp(-301), sign(secret, stamp(-301)+"."+body), http.StatusUnauthorized},
		{"far ahead", stamp(301), sign(secret, stamp(301)+"."+body), http.StatusUnauthorized},
		{"new time on an old signature", stamp(0), sign(secret, stamp(-900)+"."+body), http.StatusUnauthorized},
		{"time not signed", stamp(0), sign(secret, body), http.StatusUnauthorized},
		{"no time", "", sign(secret, "."+body), http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			next, handler := build(t, func(c *Config) { c.Provider = "ArabyBot" })
			handler.(*Verifier).now = func() time.Time { return now }
			rec := send(handler, http.MethodPost, "/", body, map[string]string{
				"X-ArabyBot-Timestamp": c.time,
				"X-ArabyBot-Signature": c.signature,
			})
			if rec.Code != c.status || (c.status == http.StatusNoContent) != (next.calls == 1) {
				t.Fatalf("status %d, want %d, %d calls", rec.Code, c.status, next.calls)
			}
			if next.calls == 1 && (next.body != body || next.verified != "arabybot") {
				t.Fatalf("the application got %q %q", next.body, next.verified)
			}
		})
	}
}

func TestOtherMethods(t *testing.T) {
	for _, provider := range []string{"meta", "arabybot"} {
		next, handler := build(t, func(c *Config) { c.Provider = provider })
		for _, method := range []string{http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions} {
			if rec := send(handler, method, "/", "", nil); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST" {
				t.Fatalf("%s: %d", method, rec.Code)
			}
		}
		if next.calls != 0 {
			t.Fatal("reached the application")
		}
	}
}

func TestLargeBody(t *testing.T) {
	small := func(c *Config) { c.MaxBodyBytes = 10 }
	next, handler := build(t, small)
	exact, over := "0123456789", "0123456789a"
	if rec := send(handler, http.MethodPost, "/", exact, map[string]string{"X-Hub-Signature-256": sign(secret, exact)}); rec.Code != http.StatusNoContent {
		t.Fatalf("a body at the limit: %d", rec.Code)
	}
	if rec := send(handler, http.MethodPost, "/", over, map[string]string{"X-Hub-Signature-256": sign(secret, over)}); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the limit: %d", rec.Code)
	}

	// Sent in parts, so the length is not known before reading.
	req := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader(over)))
	req.ContentLength = -1
	req.Header.Set("X-Hub-Signature-256", sign(secret, over))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || next.calls != 1 {
		t.Fatalf("a body of unknown length over the limit: %d", rec.Code)
	}
}

func TestReportOnly(t *testing.T) {
	next, handler := build(t, func(c *Config) { c.ReportOnly = true; c.MaxBodyBytes = 10 })
	send(handler, http.MethodPost, "/", "{}", map[string]string{verifiedHeader: "meta"})
	if next.calls != 1 || next.body != "{}" || next.verified != "" {
		t.Fatalf("got %+v", next)
	}

	req := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader("a body longer than ten")))
	req.ContentLength = -1
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if next.body != "a body longer than ten" {
		t.Fatalf("the application got %q", next.body)
	}
}

func TestFiles(t *testing.T) {
	folder := t.TempDir()
	write := func(name, content string) string {
		file := filepath.Join(folder, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	key, token := write("key", secret+"\n"), write("token", "my token\n")
	next, handler := build(t, func(c *Config) { c.Secrets = nil; c.SecretFiles = []string{key}; c.VerifyTokenFile = token })
	send(handler, http.MethodPost, "/", "{}", map[string]string{"X-Hub-Signature-256": sign(secret, "{}")})
	if next.calls != 1 {
		t.Fatal("the key from the file was not used")
	}
	if rec := send(handler, http.MethodGet, "/?hub.mode=subscribe&hub.verify_token=my+token&hub.challenge=7", "", nil); rec.Body.String() != "7" {
		t.Fatalf("got %q", rec.Body.String())
	}
}

func TestBadConfiguration(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no key":           func(c *Config) { c.Secrets = nil },
		"empty key":        func(c *Config) { c.Secrets = []string{"  "} },
		"missing file":     func(c *Config) { c.SecretFiles = []string{empty + ".none"} },
		"empty file":       func(c *Config) { c.SecretFiles = []string{empty} },
		"empty token file": func(c *Config) { c.VerifyTokenFile = empty },
		"unknown provider": func(c *Config) { c.Provider = "stripe" },
		"no body":          func(c *Config) { c.MaxBodyBytes = 0 },
		"no age":           func(c *Config) { c.MaxAgeSeconds = -1 },
	} {
		config := CreateConfig()
		config.Secrets = []string{secret}
		change(config)
		if _, err := New(context.Background(), &app{}, config, "test"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
