// Package envoycheck reads the configuration a running Envoy reports and
// says where it differs from what crawl-signer's guarantees rely on: the
// environment property E1 of docs/reference/guarantees.md.
package envoycheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Options is what the check needs to know of crawl-signer's configuration.
type Options struct {
	// SchemeHeader is the header crawl-signer reads the scheme from, which
	// the routes must choose the plain-http cluster by.
	SchemeHeader string
	// Robots says that crawl-signer fetches robots.txt, and so needs the
	// internal listener.
	Robots bool
}

// Check returns what in dump, the JSON of Envoy's /config_dump, doesn't meet
// E1, one finding per line; none means the static configuration meets it.
// What Envoy got from a management server isn't read, and is a finding:
// crawl-signer can't vouch for a configuration that may change under it.
func Check(dump []byte, o Options) ([]string, error) {
	var d configDump
	if err := json.Unmarshal(dump, &d); err != nil {
		return nil, fmt.Errorf("envoycheck: not a config dump: %w", err)
	}

	c := checker{o: o, tls: map[string]bool{}}
	var listeners []listener
	for _, cfg := range d.Configs {
		for _, cl := range cfg.StaticClusters {
			c.tls[cl.Cluster.Name] = strings.HasSuffix(
				cl.Cluster.TransportSocket.TypedConfig.Type,
				".UpstreamTlsContext",
			)
		}
		for _, l := range cfg.StaticListeners {
			listeners = append(listeners, l.Listener)
		}
		if n := len(cfg.DynamicListeners); n > 0 {
			c.addf("%d listeners come from a management server (LDS) and aren't checked", n)
		}
	}
	if len(listeners) == 0 {
		return nil, errors.New("envoycheck: the dump has no static listeners")
	}

	internal := 0
	for _, l := range listeners {
		c.listener(l)
		if l.Metadata.FilterMetadata.Crawl.Internal {
			internal++
		}
	}
	switch {
	case internal == 0 && o.Robots:
		c.addf(
			"no listener has the crawl.internal metadata: robots.txt fetches would wait on themselves",
		)
	case internal > 1:
		c.addf(
			"%d listeners have the crawl.internal metadata; only the internal listener may",
			internal,
		)
	}

	return c.findings, nil
}

type checker struct {
	o Options
	// tls says, per static cluster, whether it connects with TLS.
	tls      map[string]bool
	findings []string
}

func (c *checker) addf(format string, a ...any) {
	c.findings = append(c.findings, fmt.Sprintf(format, a...))
}

func (c *checker) listener(l listener) {
	if l.Metadata.FilterMetadata.Crawl.Internal && l.Address.Pipe.Path == "" {
		c.addf(
			"listener %s: has the crawl.internal metadata but isn't a Unix socket, "+
				"so its exemption from robots.txt isn't limited by file permissions",
			l.Name,
		)
	}

	chains := l.FilterChains
	if l.DefaultFilterChain != nil {
		chains = append(chains, *l.DefaultFilterChain)
	}
	for _, chain := range chains {
		found := false
		for _, f := range chain.Filters {
			if !strings.HasSuffix(f.TypedConfig.Type, ".HttpConnectionManager") {
				continue
			}
			found = true
			var h hcm
			if err := json.Unmarshal(f.TypedConfig.Raw, &h); err != nil {
				c.addf("listener %s: its HTTP connection manager can't be read: %v", l.Name, err)
				continue
			}
			name := c.filters(l.Name, h)
			c.routes(l.Name, h, name)
			c.accessLog(l.Name, h)
		}
		if !found {
			c.addf(
				"listener %s: a filter chain has no HTTP connection manager, "+
					"so what it forwards never reaches crawl-signer",
				l.Name,
			)
		}
	}
}

// filters checks the ext_proc filter and returns its name, by which a route
// could configure it.
func (c *checker) filters(listener string, h hcm) string {
	at := -1
	for i, f := range h.HTTPFilters {
		switch {
		case strings.HasSuffix(f.TypedConfig.Type, ".ext_proc.v3.ExternalProcessor"):
			if at < 0 {
				at = i
			}
		case strings.HasSuffix(f.TypedConfig.Type, ".dynamic_forward_proxy.v3.FilterConfig") && at < 0:
			c.addf("listener %s: the dynamic forward proxy filter comes before ext_proc", listener)
		}
	}
	if at < 0 {
		c.addf(
			"listener %s: no ext_proc filter, so requests leave unchecked and unsigned",
			listener,
		)
		return ""
	}

	f := h.HTTPFilters[at]
	var e extProc
	if err := json.Unmarshal(f.TypedConfig.Raw, &e); err != nil {
		c.addf("listener %s: its ext_proc filter can't be read: %v", listener, err)
		return f.Name
	}
	for _, bad := range []struct {
		is   bool
		what string
	}{
		{f.Disabled, "is disabled"},
		{
			e.FailureModeAllow,
			"has failure_mode_allow: true, so a request crawl-signer doesn't answer leaves unchecked",
		},
		{e.ObservabilityMode, "has observability_mode: true, so Envoy doesn't wait for the verdict"},
		{
			e.DisableImmediateResponse,
			"has disable_immediate_response: true, so Envoy ignores refusals",
		},
		{
			e.ProcessingMode.RequestHeaderMode == "SKIP",
			"has request_header_mode: SKIP, so crawl-signer never sees a request",
		},
	} {
		if bad.is {
			c.addf("listener %s: ext_proc %s", listener, bad.what)
		}
	}
	if !slices.Contains(e.MetadataOptions.ReceivingNamespaces.Untyped, "crawl") {
		c.addf(
			"listener %s: ext_proc doesn't receive the crawl metadata namespace "+
				"(metadata_options.receiving_namespaces.untyped), so the access log has no verdict",
			listener,
		)
	}

	return f.Name
}

// routes checks that a request reaches a cluster without TLS only by the
// scheme header, and that no route configures ext_proc for itself.
func (c *checker) routes(listener string, h hcm, extProcName string) {
	if h.RouteConfig == nil {
		c.addf(
			"listener %s: its routes come from a management server (RDS) and aren't checked",
			listener,
		)
		return
	}

	overridden := has(h.RouteConfig.PerFilter, extProcName)
	for _, vh := range h.RouteConfig.VirtualHosts {
		overridden = overridden || has(vh.PerFilter, extProcName)
		for i, r := range vh.Routes {
			overridden = overridden || has(r.PerFilter, extProcName)
			c.route(
				fmt.Sprintf("listener %s: route %d of virtual host %s", listener, i+1, vh.Name),
				r,
			)
		}
	}
	if overridden && extProcName != "" {
		c.addf(
			"listener %s: a route, virtual host or route configuration has its own "+
				"configuration for %s, which can turn it off",
			listener, extProcName,
		)
	}
}

// route checks the clusters r, which findings name as where, sends to.
func (c *checker) route(where string, r route) {
	if r.Route == nil {
		return
	}
	var clusters []string
	if r.Route.Cluster != "" {
		clusters = append(clusters, r.Route.Cluster)
	}
	for _, w := range r.Route.WeightedClusters.Clusters {
		clusters = append(clusters, w.Name)
	}
	if len(clusters) == 0 {
		c.addf("%s chooses its cluster in a way this check can't follow", where)
	}
	for _, name := range clusters {
		tls, known := c.tls[name]
		switch {
		case !known:
			c.addf("%s goes to cluster %s, which isn't a static cluster", where, name)
		case !tls && !c.matchesPlainHTTP(r.Match.Headers):
			c.addf(
				"%s goes to cluster %s without TLS, but doesn't require the header %s: http",
				where, name, c.o.SchemeHeader,
			)
		}
	}
}

// matchesPlainHTTP reports whether a route with these header matchers takes
// only requests whose scheme header is exactly http.
func (c *checker) matchesPlainHTTP(ms []headerMatcher) bool {
	for _, m := range ms {
		if strings.EqualFold(m.Name, c.o.SchemeHeader) && m.StringMatch.Exact == "http" &&
			!m.InvertMatch {
			return true
		}
	}
	return false
}

func (c *checker) accessLog(listener string, h hcm) {
	if !bytes.Contains(h.AccessLog, []byte("DOWNSTREAM_REMOTE_ADDRESS")) &&
		!bytes.Contains(h.AccessLog, []byte("DOWNSTREAM_DIRECT_REMOTE_ADDRESS")) {
		c.addf("listener %s: no access log records the caller's address", listener)
	}
	if !bytes.Contains(h.AccessLog, []byte("DYNAMIC_METADATA(crawl")) {
		c.addf("listener %s: no access log records the crawl metadata", listener)
	}
}

func has(m map[string]json.RawMessage, key string) bool {
	_, ok := m[key]
	return ok
}

// typed is a google.protobuf.Any as Envoy prints it: its type, and the
// whole object for a second pass.
type typed struct {
	Type string
	Raw  json.RawMessage
}

// UnmarshalJSON keeps the object and reads its @type.
func (t *typed) UnmarshalJSON(b []byte) error {
	var at struct {
		Type string `json:"@type"`
	}
	if err := json.Unmarshal(b, &at); err != nil {
		return err
	}
	t.Type, t.Raw = at.Type, append(json.RawMessage(nil), b...)
	return nil
}

type configDump struct {
	Configs []struct {
		StaticListeners []struct {
			Listener listener `json:"listener"`
		} `json:"static_listeners"`
		DynamicListeners []json.RawMessage `json:"dynamic_listeners"`
		StaticClusters   []struct {
			Cluster struct {
				Name            string `json:"name"`
				TransportSocket struct {
					TypedConfig typed `json:"typed_config"`
				} `json:"transport_socket"`
			} `json:"cluster"`
		} `json:"static_clusters"`
	} `json:"configs"`
}

type listener struct {
	Name    string `json:"name"`
	Address struct {
		Pipe struct {
			Path string `json:"path"`
		} `json:"pipe"`
	} `json:"address"`
	FilterChains       []filterChain `json:"filter_chains"`
	DefaultFilterChain *filterChain  `json:"default_filter_chain"`
	Metadata           struct {
		FilterMetadata struct {
			Crawl struct {
				Internal bool `json:"internal"`
			} `json:"crawl"`
		} `json:"filter_metadata"`
	} `json:"metadata"`
}

type filterChain struct {
	Filters []struct {
		TypedConfig typed `json:"typed_config"`
	} `json:"filters"`
}

type hcm struct {
	RouteConfig *struct {
		PerFilter    map[string]json.RawMessage `json:"typed_per_filter_config"`
		VirtualHosts []struct {
			Name      string                     `json:"name"`
			PerFilter map[string]json.RawMessage `json:"typed_per_filter_config"`
			Routes    []route                    `json:"routes"`
		} `json:"virtual_hosts"`
	} `json:"route_config"`
	HTTPFilters []struct {
		Name        string `json:"name"`
		Disabled    bool   `json:"disabled"`
		TypedConfig typed  `json:"typed_config"`
	} `json:"http_filters"`
	AccessLog json.RawMessage `json:"access_log"`
}

type route struct {
	Match struct {
		Headers []headerMatcher `json:"headers"`
	} `json:"match"`
	Route *struct {
		Cluster          string `json:"cluster"`
		WeightedClusters struct {
			Clusters []struct {
				Name string `json:"name"`
			} `json:"clusters"`
		} `json:"weighted_clusters"`
	} `json:"route"`
	PerFilter map[string]json.RawMessage `json:"typed_per_filter_config"`
}

type headerMatcher struct {
	Name        string `json:"name"`
	StringMatch struct {
		Exact string `json:"exact"`
	} `json:"string_match"`
	InvertMatch bool `json:"invert_match"`
}

type extProc struct {
	FailureModeAllow         bool `json:"failure_mode_allow"`
	ObservabilityMode        bool `json:"observability_mode"`
	DisableImmediateResponse bool `json:"disable_immediate_response"`
	ProcessingMode           struct {
		RequestHeaderMode string `json:"request_header_mode"`
	} `json:"processing_mode"`
	MetadataOptions struct {
		ReceivingNamespaces struct {
			Untyped []string `json:"untyped"`
		} `json:"receiving_namespaces"`
	} `json:"metadata_options"`
}
