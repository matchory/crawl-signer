package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const valid = `{"listen":"/run/crawl-signer/grpc.sock","envoy_socket":"/run/envoy/internal.sock",
"metrics_listen":"127.0.0.1:9100","user_agent":"Mozilla/5.0 (compatible; ExampleBot/1.0)",
"from":"bot@example.com","signature_agent":"https://bot.example.com","robots_agent":"ExampleBot",
"robots_cache_bytes":1048576,
"signing_key":{"keyid":"kid","transit":{"address":"unix:///run/bao.sock","key":"web-bot-auth","version":2}}}`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	tr := c.SigningKey.Transit
	if c.SignatureAgentForm != FormDictionary || len(c.SignatureAgentFormByHost) != 0 {
		t.Errorf(
			"signature_agent_form defaults to %q, %v",
			c.SignatureAgentForm,
			c.SignatureAgentFormByHost,
		)
	}
	if c.AdminListen != "" || c.MetricsListen != "127.0.0.1:9100" {
		t.Errorf("admin_listen %q, metrics_listen %q", c.AdminListen, c.MetricsListen)
	}
	if c.LogFormat != LogText {
		t.Errorf("log_format defaults to %q", c.LogFormat)
	}
	if c.DirectoryListen != "" {
		t.Errorf("directory_listen defaults to %q", c.DirectoryListen)
	}
	if c.StateFile != "" {
		t.Errorf("state_file defaults to %q", c.StateFile)
	}
	if c.MaxCrawlDelaySeconds != DefaultMaxCrawlDelaySeconds {
		t.Errorf("max_crawl_delay_seconds defaults to %d", c.MaxCrawlDelaySeconds)
	}
	if c.MaxRetryAfterSeconds != DefaultMaxRetryAfterSeconds {
		t.Errorf("max_retry_after_seconds defaults to %d", c.MaxRetryAfterSeconds)
	}
	if c.SchemeHeader != DefaultSchemeHeader || c.RefusalHeader != DefaultRefusalHeader {
		t.Errorf("scheme_header %q, refusal_header %q", c.SchemeHeader, c.RefusalHeader)
	}
	if c.Listen != "/run/crawl-signer/grpc.sock" || c.RobotsAgent != "ExampleBot" ||
		c.SigningKey.KeyID != "kid" ||
		tr == nil ||
		tr.Mount != DefaultTransitMount ||
		tr.Version != 2 ||
		tr.Key != "web-bot-auth" ||
		tr.Token != nil ||
		c.SigningKey.PrivateKey != nil {
		t.Errorf("got %+v, transit %+v", c, tr)
	}
}

func TestLoadPrivateKey(t *testing.T) {
	body := strings.Replace(
		valid,
		`"keyid":"kid","transit":{"address":"unix:///run/bao.sock","key":"web-bot-auth","version":2}`,
		`"private_key":{"filename":"/run/credentials/key.pem"}`,
		1,
	)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if c.SigningKey.PrivateKey == nil ||
		c.SigningKey.PrivateKey.Filename != "/run/credentials/key.pem" ||
		c.SigningKey.Transit != nil ||
		c.SigningKey.KeyID != "" {
		t.Errorf("signing key %+v", c.SigningKey)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file: want error")
	}
	if _, err := Load(write(t, "{")); err == nil {
		t.Error("malformed JSON: want error")
	}
	// A misspelt field would otherwise be ignored silently.
	if _, err := Load(write(t, strings.Replace(valid, `"from"`, `"form"`, 1))); err == nil {
		t.Error("unknown field: want error")
	}
}

func TestLoadRefuses(t *testing.T) {
	for _, tc := range []struct{ name, old, new string }{
		{"listen", `"listen":"/run/crawl-signer/grpc.sock"`, `"listen":""`},
		{"envoy_socket", `"envoy_socket":"/run/envoy/internal.sock"`, `"envoy_socket":""`},
		{"user_agent", `"user_agent":"Mozilla/5.0 (compatible; ExampleBot/1.0)"`, `"user_agent":""`},
		{"signature_agent", `"signature_agent":"https://bot.example.com"`, `"signature_agent":""`},
		{"robots_agent", `"robots_agent":"ExampleBot"`, `"robots_agent":""`},
		{"robots_agent not a token", `"robots_agent":"ExampleBot"`, `"robots_agent":"Example/Bot"`},
		{"robots_agent not in user_agent", `"robots_agent":"ExampleBot"`, `"robots_agent":"OtherBot"`},
		{"signature_agent not https", `"signature_agent":"https://bot.example.com"`, `"signature_agent":"http://bot.example.com"`},
		{"signature_agent without host", `"signature_agent":"https://bot.example.com"`, `"signature_agent":"https://"`},
		{"signature_agent with user", `"signature_agent":"https://bot.example.com"`, `"signature_agent":"https://u@bot.example.com"`},
		{"signature_agent_form", `"robots_agent"`, `"signature_agent_form":"list","robots_agent"`},
		{"signature_agent_form_by_host form", `"robots_agent"`, `"signature_agent_form_by_host":{"example.com":"list"},"robots_agent"`},
		{"signature_agent_form_by_host empty form", `"robots_agent"`, `"signature_agent_form_by_host":{"example.com":""},"robots_agent"`},
		{"signature_agent_form_by_host empty host", `"robots_agent"`, `"signature_agent_form_by_host":{"":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host uppercase", `"robots_agent"`, `"signature_agent_form_by_host":{"Example.com":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host port", `"robots_agent"`, `"signature_agent_form_by_host":{"example.com:443":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host trailing dot", `"robots_agent"`, `"signature_agent_form_by_host":{"example.com.":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host leading dot", `"robots_agent"`, `"signature_agent_form_by_host":{".example.com":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host wildcard", `"robots_agent"`, `"signature_agent_form_by_host":{"*.example.com":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host URL", `"robots_agent"`, `"signature_agent_form_by_host":{"https://example.com":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host IPv6", `"robots_agent"`, `"signature_agent_form_by_host":{"[2001:db8::1]":"dictionary"},"robots_agent"`},
		{"signature_agent_form_by_host U-label", `"robots_agent"`, `"signature_agent_form_by_host":{"bücher.example":"dictionary"},"robots_agent"`},
		{"log_format", `"robots_agent"`, `"log_format":"logfmt","robots_agent"`},
		{"robots_cache_bytes", `"robots_cache_bytes":1048576`, `"robots_cache_bytes":0`},
		{"scheme_header not a name", `"robots_agent"`, `"scheme_header":"x scheme","robots_agent"`},
		{"refusal_header not a name", `"robots_agent"`, `"refusal_header":"x:refusal","robots_agent"`},
		{"scheme_header set by crawl-signer", `"robots_agent"`, `"scheme_header":"user-agent","robots_agent"`},
		{"scheme_header kept for routing", `"robots_agent"`, `"scheme_header":"x-forwarded-proto","robots_agent"`},
		{"scheme_header is refusal_header", `"robots_agent"`, `"scheme_header":"x-h","refusal_header":"X-H","robots_agent"`},
		{"max_crawl_delay_seconds", `"robots_cache_bytes"`, `"max_crawl_delay_seconds":-1,"robots_cache_bytes"`},
		{"max_retry_after_seconds", `"robots_cache_bytes"`, `"max_retry_after_seconds":-1,"robots_cache_bytes"`},
		{"max_crawl_delay_seconds huge", `"robots_cache_bytes"`, `"max_crawl_delay_seconds":86401,"robots_cache_bytes"`},
		{"reload_interval_seconds", `"robots_cache_bytes"`, `"reload_interval_seconds":-1,"robots_cache_bytes"`},
		{"reload_interval_seconds huge", `"robots_cache_bytes"`, `"reload_interval_seconds":86401,"robots_cache_bytes"`},
		{"max_retry_after_seconds huge", `"robots_cache_bytes"`, `"max_retry_after_seconds":10000000000,"robots_cache_bytes"`},
		{"no key", `"keyid":"kid","transit":{"address":"unix:///run/bao.sock","key":"web-bot-auth","version":2}`, `"keyid":"kid"`},
		{"both keys", `"version":2}`, `"version":2},"private_key":{"filename":"k"}`},
		{"transit keyid", `"keyid":"kid",`, ``},
		{"transit key", `"key":"web-bot-auth",`, ``},
		{"transit version", `"version":2`, `"version":0`},
		{"transit address", `"address":"unix:///run/bao.sock"`, `"address":"/run/bao.sock"`},
		{"transit address host", `"address":"unix:///run/bao.sock"`, `"address":"https://"`},
		{"transit token empty", `"version":2}`, `"version":2,"token":{}}`},
		{"transit token two", `"version":2}`, `"version":2,"token":{"filename":"t","inline_string":"x"}}`},
		{"admin_listen as metrics_listen", `"metrics_listen"`, `"admin_listen":"127.0.0.1:9100","metrics_listen"`},
		{"pacing_store without redis", `"robots_agent"`, `"pacing_store":{},"robots_agent"`},
		{"pacing_store address", `"robots_agent"`, `"pacing_store":{"redis":{"address":"redis"}},"robots_agent"`},
		{"pacing_store address empty", `"robots_agent"`, `"pacing_store":{"redis":{}},"robots_agent"`},
		{"pacing_store socket", `"robots_agent"`, `"pacing_store":{"redis":{"address":"unix://"}},"robots_agent"`},
		{"pacing_store timeout", `"robots_agent"`, `"pacing_store":{"redis":{"address":"redis:6379","timeout_ms":-1}},"robots_agent"`},
		{"pacing_store timeout huge", `"robots_agent"`, `"pacing_store":{"redis":{"address":"redis:6379","timeout_ms":10001}},"robots_agent"`},
		{"pacing_store password", `"robots_agent"`, `"pacing_store":{"redis":{"address":"redis:6379","password":{}}},"robots_agent"`},
		{"private_key empty", `"keyid":"kid","transit":{"address":"unix:///run/bao.sock","key":"web-bot-auth","version":2}`, `"private_key":{}`},
	} {
		if _, err := Load(write(t, strings.Replace(valid, tc.old, tc.new, 1))); err == nil {
			t.Errorf("%s: want error", tc.name)
		}
	}
}

func TestLoadSignatureAgentForms(t *testing.T) {
	c, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"signature_agent_form":"dictionary",`+
			`"signature_agent_form_by_host":{"example.com":"string","xn--bcher-kva.example":"dictionary"},"robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c.SignatureAgentForm != FormDictionary {
		t.Errorf("signature_agent_form %q", c.SignatureAgentForm)
	}
	if c.SignatureAgentFormByHost["example.com"] != FormString ||
		c.SignatureAgentFormByHost["xn--bcher-kva.example"] != FormDictionary {
		t.Errorf("signature_agent_form_by_host %v", c.SignatureAgentFormByHost)
	}
}

func TestLoadSignatureAgentFormString(t *testing.T) {
	c, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"signature_agent_form":"string","robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c.SignatureAgentForm != FormString {
		t.Errorf("signature_agent_form %q, want %q", c.SignatureAgentForm, FormString)
	}
}

// A reload that keeps failing logs its error once while the text stays the
// same, so several bad hosts must give the same error every time.
func TestLoadNamesTheSameBadHostEveryTime(t *testing.T) {
	path := write(t, strings.Replace(valid, `"robots_agent"`,
		`"signature_agent_form_by_host":{"B.example":"string","A.example":"string",`+
			`"D.example":"string","C.example":"string"},"robots_agent"`, 1))
	for range 20 {
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), `"A.example"`) {
			t.Fatalf("got %v, want the error to name A.example", err)
		}
	}
}

func TestLoadHeaderNames(t *testing.T) {
	c, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"scheme_header":"X-Route-Scheme","refusal_header":"X-Refusal","robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c.SchemeHeader != "x-route-scheme" || c.RefusalHeader != "x-refusal" {
		t.Errorf(
			"scheme_header %q, refusal_header %q; want them lowercased",
			c.SchemeHeader,
			c.RefusalHeader,
		)
	}
}

func TestLoadDirectoryListen(t *testing.T) {
	body := strings.Replace(
		valid,
		`"metrics_listen"`,
		`"directory_listen":"127.0.0.1:9200","metrics_listen"`,
		1,
	)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if c.DirectoryListen != "127.0.0.1:9200" {
		t.Errorf("directory_listen = %q", c.DirectoryListen)
	}
}

func TestLoadMaxCrawlDelay(t *testing.T) {
	body := strings.Replace(
		valid,
		`"robots_cache_bytes"`,
		`"max_crawl_delay_seconds":5,"robots_cache_bytes"`,
		1,
	)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxCrawlDelaySeconds != 5 {
		t.Errorf("max_crawl_delay_seconds = %d, want 5", c.MaxCrawlDelaySeconds)
	}
}

func TestLoadAcceptsHTTPTransit(t *testing.T) {
	body := strings.Replace(
		valid,
		`"address":"unix:///run/bao.sock"`,
		`"address":"https://openbao.example.com:8200","mount":"bots","token":{"environment_variable":"BAO_TOKEN"}`,
		1,
	)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if tr := c.SigningKey.Transit; tr.Mount != "bots" ||
		tr.Token.EnvironmentVariable != "BAO_TOKEN" {
		t.Errorf("transit %+v", tr)
	}
}

func TestLoadRefusesUnsafeSFStrings(t *testing.T) {
	for _, bad := range []string{`a\"b`, `a\\\\b`, `a\nb`, `bü`} {
		for _, f := range []string{`"keyid":"kid"`, `"signature_agent":"https://bot.example.com"`} {
			name, _, _ := strings.Cut(f, ":")
			body := strings.Replace(valid, f, name+`:"`+bad+`"`, 1)
			if _, err := Load(write(t, body)); err == nil {
				t.Errorf("%s=%s: want error", name, bad)
			}
		}
	}
}

func TestDataSourceRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CRAWL_SIGNER_TEST_SECRET", "from-env")
	for _, tc := range []struct {
		d    DataSource
		want string
	}{
		{DataSource{Filename: p}, "from-file"},
		{DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_SECRET"}, "from-env"},
		{DataSource{InlineString: "inline"}, "inline"},
	} {
		got, err := tc.d.Read()
		if err != nil || string(got) != tc.want {
			t.Errorf("%+v: got %q, %v", tc.d, got, err)
		}
	}
	if _, err := (DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_UNSET"}).Read(); err == nil {
		t.Error("unset variable: want error")
	}
	if _, err := (DataSource{Filename: filepath.Join(t.TempDir(), "missing")}).Read(); err == nil {
		t.Error("missing file: want error")
	}
}

// Without robots.txt, nothing it needs is required.
func TestLoadSkipRobotsTxt(t *testing.T) {
	body := strings.NewReplacer(
		`"envoy_socket":"/run/envoy/internal.sock",`, ``,
		`"robots_agent":"ExampleBot",`, `"skip_robots_txt":true,`,
		`"robots_cache_bytes":1048576,`, ``,
	).Replace(valid)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SkipRobotsTxt || c.AllowInternalTargets {
		t.Errorf("got %+v", c)
	}

	// The same file without the switch is incomplete.
	if _, err := Load(
		write(t, strings.Replace(body, `"skip_robots_txt":true,`, ``, 1)),
	); err == nil {
		t.Error("loaded without robots_agent, envoy_socket and robots_cache_bytes")
	}
}

func TestLoadPublishedKeys(t *testing.T) {
	published := `"published_keys":[{"keyid":"old","transit":{"address":"unix:///run/bao.sock","key":"web-bot-auth","version":1}}],`
	c, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"directory_listen":"127.0.0.1:9200",`+published+`"robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PublishedKeys) != 1 || c.PublishedKeys[0].Transit.Mount != DefaultTransitMount {
		t.Errorf("published_keys %+v", c.PublishedKeys)
	}

	// Without the directory, nobody would see them.
	if _, err := Load(
		write(t, strings.Replace(valid, `"robots_agent"`, published+`"robots_agent"`, 1)),
	); err == nil {
		t.Error("published_keys without directory_listen")
	}

	bad := `"directory_listen":"127.0.0.1:9200","published_keys":[{"private_key":{}}],`
	if _, err := Load(
		write(t, strings.Replace(valid, `"robots_agent"`, bad+`"robots_agent"`, 1)),
	); err == nil ||
		!strings.Contains(err.Error(), "published_keys[0]") {
		t.Errorf("an invalid published key: %v", err)
	}
}

func TestLoadSignatureComponents(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SignatureComponents) != 0 || c.SignatureNonce {
		t.Errorf("defaults: components %v, nonce %v", c.SignatureComponents, c.SignatureNonce)
	}

	c, err = Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"signature_components":["@path","@method"],"signature_nonce":true,"robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.SignatureComponents, []string{"@path", "@method"}) || !c.SignatureNonce {
		t.Errorf("components %v, nonce %v", c.SignatureComponents, c.SignatureNonce)
	}

	for _, bad := range []string{`["@query-param"]`, `["@path","@path"]`, `["path"]`, `[""]`} {
		_, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
			`"signature_components":`+bad+`,"robots_agent"`, 1)))
		if err == nil || !strings.Contains(err.Error(), "signature_components") {
			t.Errorf("%s: error %v, want one naming signature_components", bad, err)
		}
	}
}

func TestLoadStateFile(t *testing.T) {
	c, err := Load(write(t, strings.Replace(valid, `"robots_agent"`,
		`"state_file":"/var/lib/crawl-signer/state.json","robots_agent"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if c.StateFile != "/var/lib/crawl-signer/state.json" {
		t.Errorf("state_file %q", c.StateFile)
	}
}

func TestLoadPacingStore(t *testing.T) {
	c, err := Load(write(t, strings.Replace(
		valid,
		`"robots_agent"`,
		`"pacing_store":{"redis":{"address":"redis:6379","password":{"inline_string":"pw"}}},"robots_agent"`,
		1,
	)))
	if err != nil {
		t.Fatal(err)
	}
	r := c.PacingStore.Redis
	if r.Address != "redis:6379" || r.KeyPrefix != DefaultRedisKeyPrefix ||
		r.TimeoutMS != DefaultRedisTimeoutMS {
		t.Errorf("redis %+v", r)
	}
	c, err = Load(write(t, strings.Replace(
		valid,
		`"robots_agent"`,
		`"pacing_store":{"redis":{"address":"unix:///run/redis.sock","key_prefix":"a:","timeout_ms":200}},"robots_agent"`,
		1,
	)))
	if err != nil {
		t.Fatal(err)
	}
	if r := c.PacingStore.Redis; r.KeyPrefix != "a:" || r.TimeoutMS != 200 {
		t.Errorf("redis %+v", r)
	}
	if c, _ := Load(write(t, valid)); c.PacingStore != nil {
		t.Errorf("pacing_store defaults to %+v", c.PacingStore)
	}
}
