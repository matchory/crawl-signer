// Package config loads crawl-signer's JSON configuration.
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/matchory/crawl-signer/internal/authority"
	"github.com/matchory/crawl-signer/internal/sign"
)

// Config is the whole configuration file. docs/reference/config.md describes
// every field.
type Config struct {
	Listen        string `json:"listen"`
	EnvoySocket   string `json:"envoy_socket"`
	MetricsListen string `json:"metrics_listen"`
	// AdminListen, if set, is the TCP address of the admin listener: the
	// metrics, and the request that fetches a robots.txt again.
	AdminListen string `json:"admin_listen"`
	// DirectoryListen, if set, is the TCP address the key directory is
	// served on.
	DirectoryListen string `json:"directory_listen"`
	UserAgent       string `json:"user_agent"`
	From            string `json:"from"`
	SignatureAgent  string `json:"signature_agent"`
	// SignatureAgentForm is how Signature-Agent is sent: "dictionary" (the
	// default, which the Web Bot Auth drafts require of signers) or
	// "string", the legacy form some verifiers still expect.
	SignatureAgentForm string `json:"signature_agent_form"`
	// SignatureAgentFormByHost gives a host and its subdomains another
	// form than SignatureAgentForm; the longest host that matches decides.
	SignatureAgentFormByHost map[string]string `json:"signature_agent_form_by_host"`
	// SignatureComponents are what signatures cover beyond @authority and
	// Signature-Agent, from sign.Order. Empty by default.
	SignatureComponents []string `json:"signature_components"`
	// SignatureNonce adds a random nonce to each signature.
	SignatureNonce   bool   `json:"signature_nonce"`
	RobotsAgent      string `json:"robots_agent"`
	RobotsCacheBytes int64  `json:"robots_cache_bytes"`
	// MaxCrawlDelaySeconds caps the Crawl-delay crawl-signer applies.
	MaxCrawlDelaySeconds int `json:"max_crawl_delay_seconds"`
	// MaxRetryAfterSeconds caps how long a Retry-After holds an origin.
	MaxRetryAfterSeconds int `json:"max_retry_after_seconds"`
	// SchemeHeader is the request header Envoy routes by and crawl-signer
	// reads the upstream scheme from: http or https, https when absent.
	SchemeHeader string `json:"scheme_header"`
	// RefusalHeader carries the reason on a response crawl-signer refuses.
	RefusalHeader string `json:"refusal_header"`
	// SkipRobotsTxt turns off robots.txt and Crawl-delay, for callers that
	// apply them themselves.
	SkipRobotsTxt bool `json:"skip_robots_txt"`
	// AllowInternalTargets lets through literal internal addresses.
	AllowInternalTargets bool       `json:"allow_internal_targets"`
	SigningKey           SigningKey `json:"signing_key"`
	// ReloadIntervalSeconds is how often crawl-signer looks for a changed
	// configuration or key file, and reloads the keys when it finds one.
	// Zero never looks: a reload then needs SIGHUP.
	ReloadIntervalSeconds int `json:"reload_interval_seconds"`
	// LogFormat is how crawl-signer writes its log: "text" (the default)
	// or "json".
	LogFormat string `json:"log_format"`
	// PublishedKeys are listed in the key directory beside SigningKey, and
	// sign it, but sign no request: the next key before a rotation, or the
	// last one after it.
	PublishedKeys []SigningKey `json:"published_keys"`
	// StateFile, if set, is the file crawl-signer keeps holds, pacing and
	// robots.txt copies in across restarts. It is read at startup only.
	StateFile string `json:"state_file"`
	// PacingStore, if set, keeps holds and pacing where every crawl-signer
	// that uses it shares them. It is read at startup only.
	PacingStore *PacingStore `json:"pacing_store"`
}

// PacingStore says where holds and pacing are shared: Redis is the only
// store there is.
type PacingStore struct {
	Redis *Redis `json:"redis"`
}

// Redis is the Redis that keeps holds and pacing.
type Redis struct {
	// Address is host:port, or unix:///path for a socket.
	Address string `json:"address"`
	// TLS connects with TLS, checking the server against the system's
	// roots.
	TLS      bool        `json:"tls"`
	Username string      `json:"username"`
	Password *DataSource `json:"password"`
	// KeyPrefix comes before every key crawl-signer writes.
	KeyPrefix string `json:"key_prefix"`
	// TimeoutMS bounds each call to Redis.
	TimeoutMS int `json:"timeout_ms"`
}

// SigningKey says where the Ed25519 signing key is: exactly one of
// PrivateKey and Transit is set.
type SigningKey struct {
	// KeyID is the signature's keyid parameter: the key's thumbprint. It is
	// computed from a private key when empty, and required with Transit,
	// where it is checked against the key's public part at startup.
	KeyID      string      `json:"keyid"`
	PrivateKey *DataSource `json:"private_key"`
	Transit    *Transit    `json:"transit"`
}

// Transit is an OpenBao or Vault Transit key that signs on crawl-signer's
// behalf, so the private key never leaves the server.
type Transit struct {
	// Address is unix:///path for a local proxy's socket, or an http or
	// https URL.
	Address string `json:"address"`
	Mount   string `json:"mount"`
	Key     string `json:"key"`
	Version int    `json:"version"`
	// Token is the client token. Leave it out when a proxy in front of
	// the server adds the token itself.
	Token *DataSource `json:"token"`
}

// DataSource is a secret's location, in the shape of Envoy's
// config.core.v3.DataSource: exactly one field is set.
type DataSource struct {
	Filename            string `json:"filename"`
	EnvironmentVariable string `json:"environment_variable"`
	InlineString        string `json:"inline_string"`
}

// The forms of the Signature-Agent header.
const (
	FormString     = "string"
	FormDictionary = "dictionary"
)

// The formats of the log.
const (
	LogText = "text"
	LogJSON = "json"
)

// DefaultMaxCrawlDelaySeconds is the Crawl-delay cap when none is configured.
const DefaultMaxCrawlDelaySeconds = 60

// DefaultMaxRetryAfterSeconds is the Retry-After cap when none is configured.
const DefaultMaxRetryAfterSeconds = 3600

const (
	maxCrawlDelaySeconds     = 24 * 60 * 60
	maxRetryAfterSeconds     = 7 * 24 * 60 * 60
	maxReloadIntervalSeconds = 24 * 60 * 60
)

// The headers' names when none are configured.
const (
	DefaultSchemeHeader  = "x-crawl-scheme"
	DefaultRefusalHeader = "x-crawl-gateway-refusal"
)

// DefaultTransitMount is the mount Transit is read from when Mount is empty.
const DefaultTransitMount = "transit"

// The Redis pacing store's defaults.
const (
	DefaultRedisKeyPrefix = "crawl-signer:"
	DefaultRedisTimeoutMS = 50
	maxRedisTimeoutMS     = 10_000
)

// Load reads and validates the configuration at path.
func Load(path string) (Config, error) {
	var c Config

	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}

	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}

	if c.SignatureAgentForm == "" {
		c.SignatureAgentForm = FormDictionary
	}

	if c.LogFormat == "" {
		c.LogFormat = LogText
	}

	if c.MaxCrawlDelaySeconds == 0 {
		c.MaxCrawlDelaySeconds = DefaultMaxCrawlDelaySeconds
	}

	if c.MaxRetryAfterSeconds == 0 {
		c.MaxRetryAfterSeconds = DefaultMaxRetryAfterSeconds
	}

	if c.SchemeHeader == "" {
		c.SchemeHeader = DefaultSchemeHeader
	}

	if c.RefusalHeader == "" {
		c.RefusalHeader = DefaultRefusalHeader
	}

	// Envoy hands crawl-signer header names in lowercase.
	c.SchemeHeader = strings.ToLower(c.SchemeHeader)
	c.RefusalHeader = strings.ToLower(c.RefusalHeader)

	for _, k := range append([]*SigningKey{&c.SigningKey}, pointers(c.PublishedKeys)...) {
		if k.Transit != nil && k.Transit.Mount == "" {
			k.Transit.Mount = DefaultTransitMount
		}
	}

	c.PacingStore.setDefaults()

	return c, c.validate()
}

// Read returns the secret's bytes.
func (d DataSource) Read() ([]byte, error) {
	switch {
	case d.Filename != "":
		return os.ReadFile(d.Filename)
	case d.EnvironmentVariable != "":
		v, ok := os.LookupEnv(d.EnvironmentVariable)
		if !ok || v == "" {
			return nil, fmt.Errorf("environment variable %s is not set", d.EnvironmentVariable)
		}

		return []byte(v), nil
	default:
		return []byte(d.InlineString), nil
	}
}

func (d DataSource) validate(name string) error {
	set := 0

	for _, v := range []string{d.Filename, d.EnvironmentVariable, d.InlineString} {
		if v != "" {
			set++
		}
	}

	if set != 1 {
		return fmt.Errorf(
			"config: %s needs exactly one of filename, environment_variable and inline_string",
			name,
		)
	}

	return nil
}

func (c Config) validate() error {
	for _, f := range []struct{ name, value string }{
		{"listen", c.Listen},
		{"user_agent", c.UserAgent},
		{"signature_agent", c.SignatureAgent},
	} {
		if f.value == "" {
			return fmt.Errorf("config: %s is required", f.name)
		}
	}

	// Both values are embedded in quoted structured-field strings.
	for _, f := range []struct{ name, value string }{
		{"signing_key.keyid", c.SigningKey.KeyID},
		{"signature_agent", c.SignatureAgent},
	} {
		if !sfString(f.value) {
			return fmt.Errorf(
				"config: %s contains a character not allowed in a structured-field string",
				f.name,
			)
		}
	}

	if err := c.validateRobots(); err != nil {
		return err
	}

	if err := c.validateHeaders(); err != nil {
		return err
	}

	if err := c.validateForms(); err != nil {
		return err
	}

	// Verifiers fetch the key directory from this URL.
	if u, err := url.Parse(c.SignatureAgent); err != nil || u.Scheme != "https" || u.Host == "" ||
		u.User != nil {
		return errors.New("config: signature_agent must be an https:// URL with a host")
	}

	// An unbounded cap would overflow a time.Duration into a negative one,
	// which turns the hold off.
	if c.MaxRetryAfterSeconds < 0 || c.MaxRetryAfterSeconds > maxRetryAfterSeconds {
		return fmt.Errorf(
			"config: max_retry_after_seconds must be between 0 and %d",
			maxRetryAfterSeconds,
		)
	}

	if err := c.SigningKey.validate(); err != nil {
		return err
	}

	// The first that fails; both only read c.
	return cmp.Or(c.validatePacingStore(), c.validateReloads())
}

// setDefaults fills in what a Redis pacing store leaves out.
func (p *PacingStore) setDefaults() {
	if p == nil || p.Redis == nil {
		return
	}
	if p.Redis.KeyPrefix == "" {
		p.Redis.KeyPrefix = DefaultRedisKeyPrefix
	}
	if p.Redis.TimeoutMS == 0 {
		p.Redis.TimeoutMS = DefaultRedisTimeoutMS
	}
}

// validatePacingStore checks that a pacing store names Redis, and how to
// reach it.
func (c Config) validatePacingStore() error {
	if c.PacingStore == nil {
		return nil
	}
	r := c.PacingStore.Redis
	if r == nil {
		return errors.New("config: pacing_store needs redis")
	}
	if path, ok := strings.CutPrefix(r.Address, "unix://"); ok {
		if path == "" {
			return errors.New(
				"config: pacing_store.redis.address needs a socket path after unix://",
			)
		}
	} else if host, port, err := net.SplitHostPort(r.Address); err != nil || host == "" || port == "" {
		return errors.New("config: pacing_store.redis.address must be host:port or unix:///path")
	}
	if r.TimeoutMS < 1 || r.TimeoutMS > maxRedisTimeoutMS {
		return fmt.Errorf(
			"config: pacing_store.redis.timeout_ms must be between 1 and %d",
			maxRedisTimeoutMS,
		)
	}
	if r.Password != nil {
		return r.Password.validate("pacing_store.redis.password")
	}
	return nil
}

// validateForms checks the log format and the Signature-Agent form, and that
// each host given a form of its own is written the way a request's host is
// compared with it: a lowercase DNS name in its A-label form, without a port
// or a trailing dot. Then it checks the signature components.
func (c Config) validateForms() error {
	if c.LogFormat != LogText && c.LogFormat != LogJSON {
		return errors.New(`config: log_format must be "text" or "json"`)
	}

	if !form(c.SignatureAgentForm) {
		return errors.New(`config: signature_agent_form must be "string" or "dictionary"`)
	}

	// In order: a reload that keeps failing logs its error once, as long as
	// the error stays the same.
	for _, host := range slices.Sorted(maps.Keys(c.SignatureAgentFormByHost)) {
		if host == "" || strings.ContainsAny(host, ":[") || authority.Canonical("", host) != host {
			return fmt.Errorf(
				"config: signature_agent_form_by_host: %q must be a lowercase hostname, "+
					"an internationalized one in its xn-- form, without a port, a trailing dot or a wildcard",
				host,
			)
		}

		if f := c.SignatureAgentFormByHost[host]; !form(f) {
			return fmt.Errorf(
				`config: signature_agent_form_by_host: %q must be "string" or "dictionary"`,
				host,
			)
		}
	}

	return c.validateComponents()
}

// validateListeners refuses one address for two listeners: the second
// would fail to bind, with an error that reads as another process's fault.
func (c Config) validateListeners() error {
	if c.AdminListen != "" && c.AdminListen == c.MetricsListen {
		return errors.New("config: admin_listen and metrics_listen must differ")
	}

	return nil
}

func form(f string) bool { return f == FormString || f == FormDictionary }

// validateComponents refuses a component crawl-signer can't cover, and one
// listed twice, which would sign the same line twice.
func (c Config) validateComponents() error {
	for i, id := range c.SignatureComponents {
		if !slices.Contains(sign.Order, id) {
			return fmt.Errorf("config: signature_components: %q must be one of %s",
				id, strings.Join(sign.Order, ", "))
		}

		if slices.Contains(c.SignatureComponents[:i], id) {
			return fmt.Errorf("config: signature_components: %q is listed twice", id)
		}
	}

	return nil
}

// validateReloads checks what a reload reads again: how often to look, and
// the published keys.
func (c Config) validateReloads() error {
	if c.ReloadIntervalSeconds < 0 || c.ReloadIntervalSeconds > maxReloadIntervalSeconds {
		return fmt.Errorf(
			"config: reload_interval_seconds must be between 0 and %d",
			maxReloadIntervalSeconds,
		)
	}

	if len(c.PublishedKeys) > 0 && c.DirectoryListen == "" {
		return errors.New("config: published_keys needs directory_listen")
	}

	for i, k := range c.PublishedKeys {
		if err := k.validate(); err != nil {
			return fmt.Errorf("published_keys[%d]: %w", i, err)
		}
	}

	return c.validateListeners()
}

func pointers(keys []SigningKey) []*SigningKey {
	out := make([]*SigningKey, len(keys))
	for i := range keys {
		out[i] = &keys[i]
	}

	return out
}

// validateRobots checks what robots.txt and Crawl-delay need, unless
// skip_robots_txt turns them off.
func (c Config) validateRobots() error {
	if c.SkipRobotsTxt {
		return nil
	}

	for _, f := range []struct{ name, value string }{
		{"envoy_socket", c.EnvoySocket},
		{"robots_agent", c.RobotsAgent},
	} {
		if f.value == "" {
			return fmt.Errorf("config: %s is required", f.name)
		}
	}

	if c.RobotsCacheBytes <= 0 {
		return errors.New("config: robots_cache_bytes must be > 0")
	}

	// As for max_retry_after_seconds; robots.txt delays stop at a day anyway.
	if c.MaxCrawlDelaySeconds < 0 || c.MaxCrawlDelaySeconds > maxCrawlDelaySeconds {
		return fmt.Errorf(
			"config: max_crawl_delay_seconds must be between 0 and %d",
			maxCrawlDelaySeconds,
		)
	}

	return c.validateAgents()
}

func (c Config) validateHeaders() error {
	for _, f := range []struct{ name, value string }{
		{"scheme_header", c.SchemeHeader},
		{"refusal_header", c.RefusalHeader},
	} {
		if !headerName(f.value) {
			return fmt.Errorf("config: %s is not a header name", f.name)
		}
	}

	// A header crawl-signer sets, or Envoy needs, can't also choose the
	// scheme.
	if reservedHeaders[c.SchemeHeader] || c.SchemeHeader == c.RefusalHeader {
		return fmt.Errorf(
			"config: scheme_header %q is a header crawl-signer or Envoy uses",
			c.SchemeHeader,
		)
	}

	return nil
}

// validateAgents ties the robots.txt product token to the User-Agent, as
// RFC 9309 section 2.2.1 asks: a site's rules for the crawler must name what
// the site sees in its logs.
func (c Config) validateAgents() error {
	for _, r := range c.RobotsAgent {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '_' && r != '-' {
			return errors.New(
				"config: robots_agent may contain only letters, '_' and '-' (RFC 9309)",
			)
		}
	}

	if !strings.Contains(strings.ToLower(c.UserAgent), strings.ToLower(c.RobotsAgent)) {
		return errors.New("config: user_agent must contain robots_agent")
	}

	return nil
}

func (k SigningKey) validate() error {
	switch {
	case (k.PrivateKey == nil) == (k.Transit == nil):
		return errors.New("config: signing_key needs exactly one of private_key and transit")
	case k.PrivateKey != nil:
		return k.PrivateKey.validate("signing_key.private_key")
	}

	t := k.Transit
	if k.KeyID == "" {
		return errors.New("config: signing_key.keyid is required with transit")
	}

	if t.Key == "" {
		return errors.New("config: signing_key.transit.key is required")
	}

	if t.Version < 1 {
		return errors.New("config: signing_key.transit.version must be >= 1")
	}

	if !validAddress(t.Address) {
		return errors.New(
			"config: signing_key.transit.address must be unix:///path or an http(s) URL",
		)
	}

	if t.Token != nil {
		return t.Token.validate("signing_key.transit.token")
	}

	return nil
}

// reservedHeaders are the headers crawl-signer sets on a request, and those
// Envoy needs to route it.
var reservedHeaders = map[string]bool{
	"host": true, "x-forwarded-proto": true, "user-agent": true, "from": true,
	"signature": true, "signature-input": true, "signature-agent": true,
}

// headerName reports whether s is an RFC 9110 token, as a field name is.
func headerName(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') &&
			!strings.ContainsRune("!#$%&'*+-.^_`|~", r) {
			return false
		}
	}

	return s != ""
}

// sfString reports whether s fits an RFC 8941 sf-string without escapes.
func sfString(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return false
		}
	}

	return true
}

// validAddress reports whether a is unix:///path or an http(s) URL with a host.
func validAddress(a string) bool {
	u, err := url.Parse(a)
	if err != nil {
		return false
	}

	switch u.Scheme {
	case "unix":
		return u.Path != ""
	case "http", "https":
		return u.Host != ""
	}

	return false
}
