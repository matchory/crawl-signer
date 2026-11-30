package envoycheck

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

var options = Options{SchemeHeader: "x-crawl-scheme", Robots: true}

// load returns testdata/config_dump.json: what Envoy 1.40.2 reports at
// /config_dump for examples/envoy.yaml, without the bootstrap section, which
// repeats the rest. The end-to-end test checks the dump of the Envoy it runs.
func load(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/config_dump.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// at follows path through maps, by key, and lists, by index.
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch p := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok || m[p] == nil {
				t.Fatalf("no %q in the dump (path %v)", p, path)
			}
			v = m[p]
		case int:
			l, ok := v.([]any)
			if !ok || p >= len(l) {
				t.Fatalf("no element %d in the dump (path %v)", p, path)
			}
			v = l[p]
		}
	}
	return v
}

func object(t *testing.T, v any, path ...any) map[string]any {
	t.Helper()
	m, ok := at(t, v, path...).(map[string]any)
	if !ok {
		t.Fatalf("%v is no object", path)
	}
	return m
}

// listener returns the dump's i-th listener: 0 is callers, 1 is internal.
func listenerOf(t *testing.T, d map[string]any, i int) map[string]any {
	t.Helper()
	for _, c := range at(t, d, "configs").([]any) {
		if c.(map[string]any)["static_listeners"] != nil {
			return object(t, c, "static_listeners", i, "listener")
		}
	}
	t.Fatal("no listeners in the dump")
	return nil
}

func hcmOf(t *testing.T, d map[string]any, i int) map[string]any {
	t.Helper()
	return object(t, listenerOf(t, d, i), "filter_chains", 0, "filters", 0, "typed_config")
}

func extProcOf(t *testing.T, d map[string]any, i int) map[string]any {
	t.Helper()
	return object(t, hcmOf(t, d, i), "http_filters", 0, "typed_config")
}

func routeOf(t *testing.T, d map[string]any, i int) map[string]any {
	t.Helper()
	return object(t, hcmOf(t, d, 0), "route_config", "virtual_hosts", 0, "routes", i)
}

func TestExampleMeetsE1(t *testing.T) {
	b, err := os.ReadFile("testdata/config_dump.json")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Check(b, options)
	if err != nil || len(findings) != 0 {
		t.Errorf("the example configuration: %v, %q", err, findings)
	}
}

func TestFindings(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, d map[string]any)
		o      Options
		// want is a part of each finding, in order.
		want []string
	}{
		{
			name: "failure_mode_allow",
			change: func(t *testing.T, d map[string]any) {
				extProcOf(t, d, 0)["failure_mode_allow"] = true
			},
			want: []string{"listener callers: ext_proc has failure_mode_allow: true"},
		},
		{
			name: "observability mode, no immediate response, no request headers",
			change: func(t *testing.T, d map[string]any) {
				e := extProcOf(t, d, 1)
				e["observability_mode"] = true
				e["disable_immediate_response"] = true
				object(t, e, "processing_mode")["request_header_mode"] = "SKIP"
			},
			want: []string{
				"listener internal: ext_proc has observability_mode",
				"listener internal: ext_proc has disable_immediate_response",
				"listener internal: ext_proc has request_header_mode: SKIP",
			},
		},
		{
			name: "ext_proc disabled",
			change: func(t *testing.T, d map[string]any) {
				object(t, hcmOf(t, d, 0), "http_filters", 0)["disabled"] = true
			},
			want: []string{"listener callers: ext_proc is disabled"},
		},
		{
			name: "no ext_proc",
			change: func(t *testing.T, d map[string]any) {
				h := hcmOf(t, d, 0)
				h["http_filters"] = h["http_filters"].([]any)[1:]
			},
			want: []string{
				"listener callers: the dynamic forward proxy filter comes before ext_proc",
				"listener callers: no ext_proc filter",
			},
		},
		{
			name: "ext_proc after the forward proxy",
			change: func(t *testing.T, d map[string]any) {
				f := hcmOf(t, d, 0)["http_filters"].([]any)
				f[0], f[1] = f[1], f[0]
			},
			want: []string{"listener callers: the dynamic forward proxy filter comes before ext_proc"},
		},
		{
			name: "the crawl metadata isn't received",
			change: func(t *testing.T, d map[string]any) {
				delete(extProcOf(t, d, 0), "metadata_options")
			},
			want: []string{"listener callers: ext_proc doesn't receive the crawl metadata namespace"},
		},
		{
			name: "the default route goes out without TLS",
			change: func(t *testing.T, d map[string]any) {
				object(t, routeOf(t, d, 1), "route")["cluster"] = "dfp_http"
			},
			want: []string{
				"route 2 of virtual host any goes to cluster dfp_http without TLS, " +
					"but doesn't require the header x-crawl-scheme: http",
			},
		},
		{
			name:   "crawl-signer reads another scheme header",
			change: func(*testing.T, map[string]any) {},
			o:      Options{SchemeHeader: "x-scheme", Robots: true},
			want: []string{
				"listener callers: route 1 of virtual host any goes to cluster dfp_http without TLS",
				"listener internal: route 1 of virtual host any goes to cluster dfp_http without TLS",
			},
		},
		{
			name: "the route takes every value but http",
			change: func(t *testing.T, d map[string]any) {
				object(t, routeOf(t, d, 0), "match", "headers", 0)["invert_match"] = true
			},
			want: []string{"route 1 of virtual host any goes to cluster dfp_http without TLS"},
		},
		{
			name: "a weighted cluster without TLS",
			change: func(t *testing.T, d map[string]any) {
				routeOf(t, d, 1)["route"] = map[string]any{
					"weighted_clusters": map[string]any{
						"clusters": []any{
							map[string]any{"name": "dfp_https"},
							map[string]any{"name": "dfp_http"},
						},
					},
				}
			},
			want: []string{"route 2 of virtual host any goes to cluster dfp_http without TLS"},
		},
		{
			name: "a cluster chosen by a header, and one that isn't static",
			change: func(t *testing.T, d map[string]any) {
				routeOf(t, d, 0)["route"] = map[string]any{"cluster_header": "x-cluster"}
				object(t, routeOf(t, d, 1), "route")["cluster"] = "elsewhere"
			},
			want: []string{
				"route 1 of virtual host any chooses its cluster in a way this check can't follow",
				"route 2 of virtual host any goes to cluster elsewhere, which isn't a static cluster",
			},
		},
		{
			name: "a route configures ext_proc",
			change: func(t *testing.T, d map[string]any) {
				routeOf(t, d, 1)["typed_per_filter_config"] = map[string]any{
					"envoy.filters.http.ext_proc": map[string]any{"disabled": true},
				}
			},
			want: []string{"listener callers: a route, virtual host or route configuration has its own"},
		},
		{
			name: "routes from RDS",
			change: func(t *testing.T, d map[string]any) {
				delete(hcmOf(t, d, 0), "route_config")
			},
			want: []string{"listener callers: its routes come from a management server (RDS)"},
		},
		{
			name: "no access log",
			change: func(t *testing.T, d map[string]any) {
				delete(hcmOf(t, d, 0), "access_log")
			},
			want: []string{
				"listener callers: no access log records the caller's address",
				"listener callers: no access log records the crawl metadata",
			},
		},
		{
			name: "no internal listener",
			change: func(t *testing.T, d map[string]any) {
				delete(listenerOf(t, d, 1), "metadata")
			},
			want: []string{"no listener has the crawl.internal metadata"},
		},
		{
			name: "no internal listener, and none needed",
			change: func(t *testing.T, d map[string]any) {
				delete(listenerOf(t, d, 1), "metadata")
			},
			o: Options{SchemeHeader: "x-crawl-scheme"},
		},
		{
			name: "the callers' listener is marked internal",
			change: func(t *testing.T, d map[string]any) {
				listenerOf(t, d, 0)["metadata"] = listenerOf(t, d, 1)["metadata"]
			},
			want: []string{
				"listener callers: has the crawl.internal metadata but isn't a Unix socket",
				"2 listeners have the crawl.internal metadata",
			},
		},
		{
			name: "a listener that forwards without HTTP",
			change: func(t *testing.T, d map[string]any) {
				object(t, listenerOf(t, d, 0), "filter_chains", 0)["filters"] = []any{
					map[string]any{"name": "envoy.filters.network.tcp_proxy"},
				}
			},
			want: []string{"listener callers: a filter chain has no HTTP connection manager"},
		},
		{
			name: "listeners from LDS",
			change: func(t *testing.T, d map[string]any) {
				c := at(t, d, "configs").([]any)
				d["configs"] = append(c, map[string]any{"dynamic_listeners": []any{map[string]any{}}})
			},
			want: []string{"1 listeners come from a management server (LDS)"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := load(t)
			tc.change(t, d)
			b, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			o := tc.o
			if o == (Options{}) {
				o = options
			}
			got, err := Check(b, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("findings %q, want %q", got, tc.want)
			}
			for i, want := range tc.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("finding %q, want %q", got[i], want)
				}
			}
		})
	}
}

func TestNoDump(t *testing.T) {
	for _, in := range []string{"", "<html>", "{}", `{"configs": [{}]}`} {
		if findings, err := Check([]byte(in), options); err == nil {
			t.Errorf("%q: no error, findings %q", in, findings)
		}
	}
}
