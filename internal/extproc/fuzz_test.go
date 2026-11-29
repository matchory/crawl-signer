package extproc

import "testing"

// Guards: G4
//
// FuzzHeaders: whatever headers a caller sends, a request crawl-signer lets
// through leaves with the gateway's User-Agent, From and signature, and with
// nothing else of the caller's removed.
func FuzzHeaders(f *testing.F) {
	f.Add("User-Agent", "spoof", "Signature", "sig1=:AA==:")
	f.Add("cookie", "a=b", "From", "me@example.org")
	f.Add("Accept", "*/*", "signature-agent", `"https://evil.example"`)

	f.Fuzz(func(t *testing.T, n1, v1, n2, v2 string) {
		fx := newFixture()
		r := fx.run(t, request(callerAddr, n1, v1, n2, v2))

		if r.GetRequestHeaders() == nil {
			return
		}

		set, remove := mutation(t, r)
		if set["user-agent"] != cfg.UserAgent || set["from"] != cfg.From ||
			set["signature"] != "sig1=:example.com:" ||
			set["signature-agent"] == "" || set["signature-input"] == "" {
			t.Fatalf("headers %q=%q %q=%q: set %v", n1, v1, n2, v2, set)
		}

		if len(remove) != 0 {
			t.Fatalf("headers %q=%q %q=%q: removed %v", n1, v1, n2, v2, remove)
		}
	})
}
