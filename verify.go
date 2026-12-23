// Package traefik_webhook_verify checks the signature of a webhook before the
// request reaches the application behind Traefik.
package traefik_webhook_verify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// The senders this plugin knows.
const (
	providerMeta     = "meta"
	providerArabyBot = "arabybot"
)

// verifiedHeader tells the application which sender was proved. A value that
// arrives from outside is always removed.
const verifiedHeader = "X-Webhook-Verified"

// Config is the plugin configuration.
type Config struct {
	// Provider is "meta" (WhatsApp, Messenger, Instagram and other Meta apps) or "arabybot".
	Provider string `json:"provider,omitempty"`
	// Secrets are the keys a signature may be made with. Two keys let you change one without losing messages.
	Secrets []string `json:"secrets,omitempty"`
	// SecretFiles are files that hold one key each, such as Docker secrets.
	SecretFiles []string `json:"secretFiles,omitempty"`
	// VerifyToken answers Meta's subscription check. Empty leaves the check to the application.
	VerifyToken string `json:"verifyToken,omitempty"`
	// VerifyTokenFile is a file that holds the verify token.
	VerifyTokenFile string `json:"verifyTokenFile,omitempty"`
	// MaxBodyBytes is the largest body that is read. Meta sends up to 3 MB.
	MaxBodyBytes int64 `json:"maxBodyBytes,omitempty"`
	// MaxAgeSeconds is how old a timestamped request may be (arabybot).
	MaxAgeSeconds int64 `json:"maxAgeSeconds,omitempty"`
	// ReportOnly lets every request pass and writes what would have been refused to the log.
	ReportOnly bool `json:"reportOnly,omitempty"`
	// Log writes each refused request to the log.
	Log bool `json:"log,omitempty"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		Provider:      providerMeta,
		MaxBodyBytes:  3 * 1024 * 1024,
		MaxAgeSeconds: 300,
	}
}

// Verifier is the middleware.
type Verifier struct {
	next        http.Handler
	name        string
	provider    string
	secrets     [][]byte
	verifyToken string
	maxBody     int64
	maxAge      int64
	reportOnly  bool
	log         bool
	now         func() time.Time
}

// refusal is an answer to a request that did not pass.
type refusal struct {
	status int
	reason string
}

// New creates the middleware. A missing key is an error, so a mistake in the
// configuration closes the route instead of opening it.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	provider := strings.ToLower(strings.TrimSpace(config.Provider))
	if provider == "" {
		provider = providerMeta
	}
	if provider != providerMeta && provider != providerArabyBot {
		return nil, fmt.Errorf("provider must be %q or %q, not %q", providerMeta, providerArabyBot, config.Provider)
	}

	secrets, err := readSecrets(config.Secrets, config.SecretFiles)
	if err != nil {
		return nil, err
	}
	if len(secrets) == 0 {
		return nil, errors.New("no key to check signatures with: set secrets or secretFiles")
	}

	token := strings.TrimSpace(config.VerifyToken)
	if config.VerifyTokenFile != "" {
		token, err = readFile(config.VerifyTokenFile)
		if err != nil {
			return nil, fmt.Errorf("verifyTokenFile: %w", err)
		}
	}

	if config.MaxBodyBytes <= 0 {
		return nil, errors.New("maxBodyBytes must be more than 0")
	}
	if config.MaxAgeSeconds <= 0 {
		return nil, errors.New("maxAgeSeconds must be more than 0")
	}

	return &Verifier{
		next:        next,
		name:        name,
		provider:    provider,
		secrets:     secrets,
		verifyToken: token,
		maxBody:     config.MaxBodyBytes,
		maxAge:      config.MaxAgeSeconds,
		reportOnly:  config.ReportOnly,
		log:         config.Log,
		now:         time.Now,
	}, nil
}

func readSecrets(values, files []string) ([][]byte, error) {
	var secrets [][]byte
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			secrets = append(secrets, []byte(value))
		}
	}
	for _, file := range files {
		value, err := readFile(file)
		if err != nil {
			return nil, fmt.Errorf("secretFiles: %w", err)
		}
		secrets = append(secrets, []byte(value))
	}
	return secrets, nil
}

func readFile(file string) (string, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(content))
	if value == "" {
		return "", fmt.Errorf("%s is empty", file)
	}
	return value, nil
}

func (v *Verifier) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	req.Header.Del(verifiedHeader)

	if v.provider == providerMeta && req.Method == http.MethodGet {
		v.subscription(rw, req)
		return
	}

	if req.Method != http.MethodPost {
		v.refuse(rw, req, refusal{http.StatusMethodNotAllowed, "only POST is accepted"})
		return
	}

	body, refused := v.read(req)
	if refused != nil {
		v.refuse(rw, req, *refused)
		return
	}
	if refused = v.check(req, body); refused != nil {
		v.refuse(rw, req, *refused)
		return
	}

	req.Header.Set(verifiedHeader, v.provider)
	v.next.ServeHTTP(rw, req)
}

// subscription answers the request Meta sends once, when the address is saved
// in the app: GET ?hub.mode=subscribe&hub.verify_token=…&hub.challenge=…
func (v *Verifier) subscription(rw http.ResponseWriter, req *http.Request) {
	if v.verifyToken == "" {
		v.next.ServeHTTP(rw, req)
		return
	}

	query := req.URL.Query()
	if query.Get("hub.mode") != "subscribe" {
		v.refuse(rw, req, refusal{http.StatusForbidden, "not a subscription request"})
		return
	}
	if !same([]byte(query.Get("hub.verify_token")), []byte(v.verifyToken)) {
		v.refuse(rw, req, refusal{http.StatusForbidden, "the verify token is different"})
		return
	}

	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(rw, query.Get("hub.challenge"))
}

// read takes the body and puts it back, because the signature covers the exact bytes.
func (v *Verifier) read(req *http.Request) ([]byte, *refusal) {
	if req.ContentLength > v.maxBody {
		return nil, &refusal{http.StatusRequestEntityTooLarge, "the body is too large"}
	}

	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(req.Body, v.maxBody+1))
		if err != nil {
			return nil, &refusal{http.StatusBadRequest, "the body could not be read"}
		}
		if int64(len(body)) > v.maxBody {
			if v.reportOnly {
				// Nothing may be lost in this mode: the part that was read goes back in front of the rest.
				req.Body = joined{io.MultiReader(bytes.NewReader(body), req.Body), req.Body}
			}
			return nil, &refusal{http.StatusRequestEntityTooLarge, "the body is too large"}
		}
		_ = req.Body.Close()
	}

	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.TransferEncoding = nil
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return body, nil
}

type joined struct {
	io.Reader
	io.Closer
}

func (v *Verifier) check(req *http.Request, body []byte) *refusal {
	header := "X-Hub-Signature-256"
	signed := body

	if v.provider == providerArabyBot {
		header = "X-ArabyBot-Signature"
		stamp := req.Header.Get("X-ArabyBot-Timestamp")
		sent, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil {
			return &refusal{http.StatusUnauthorized, "the timestamp is missing"}
		}
		age := v.now().Unix() - sent
		if age > v.maxAge || age < -v.maxAge {
			return &refusal{http.StatusUnauthorized, "the request is too old"}
		}
		signed = append([]byte(stamp+"."), body...)
	}

	value := req.Header.Get(header)
	if value == "" {
		return &refusal{http.StatusUnauthorized, "the signature is missing"}
	}
	given, err := hex.DecodeString(strings.TrimPrefix(value, "sha256="))
	if err != nil || !strings.HasPrefix(value, "sha256=") {
		return &refusal{http.StatusUnauthorized, "the signature is not readable"}
	}

	for _, secret := range v.secrets {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write(signed)
		if hmac.Equal(mac.Sum(nil), given) {
			return nil
		}
	}
	return &refusal{http.StatusUnauthorized, "the signature is wrong"}
}

func (v *Verifier) refuse(rw http.ResponseWriter, req *http.Request, r refusal) {
	if v.log || v.reportOnly {
		word := "refused"
		if v.reportOnly {
			word = "would refuse"
		}
		_, _ = os.Stdout.WriteString(fmt.Sprintf("[%s] %s %s %q from %s: %s\n", v.name, word, req.Method, req.URL.Path, req.RemoteAddr, r.reason))
	}
	if v.reportOnly {
		v.next.ServeHTTP(rw, req)
		return
	}
	if r.status == http.StatusMethodNotAllowed {
		rw.Header().Set("Allow", http.MethodPost)
	}
	http.Error(rw, r.reason, r.status)
}

// same compares two values in a time that does not depend on where they differ.
func same(a, b []byte) bool {
	x, y := sha256.Sum256(a), sha256.Sum256(b)
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}
