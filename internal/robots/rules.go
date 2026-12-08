// Package robots decides whether robots.txt (RFC 9309) lets the crawler fetch
// a path, fetching and caching each origin's file.
package robots

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jimsmart/grobotstxt"
)

// grobotstxt's matcher only answers one URL per parse, so its parser callbacks
// collect the selected group's rules and grobotstxt.Matches matches them.

// ruleOverhead approximates the per-rule bytes beyond the pattern itself.
const ruleOverhead = 32

// rulesOverhead approximates the bytes of an entry with no rules, so even an
// allow-all entry counts toward the cache bound.
const rulesOverhead = 64

type rule struct {
	pattern string
	allow   bool
}

// delayLimit bounds a parsed Crawl-delay so that converting it can't overflow.
const delayLimit = 24 * time.Hour

// maxRules bounds the distinct rules of a group. Matching costs up to the
// rule count times the path length, so a group with more disallows every
// path rather than letting a robots.txt make each request expensive.
const maxRules = 10000

// Rules is the compiled rule list of the group that applies to one agent,
// ordered so the first match is the decision: longest pattern first, allow
// before disallow on equal length.
type Rules struct {
	rules []rule
	// tooMany marks a group over maxRules: every path is disallowed.
	tooMany bool
	// Delay is the group's Crawl-delay, zero without one. RFC 9309 doesn't
	// define it; it is read as seconds between requests, as Bing and Yandex do.
	Delay time.Duration
}

// Parse selects the group for agent (or * if no group names it) and compiles
// its rules.
func Parse(body []byte, agent string) Rules {
	h := &collector{agent: agent}
	grobotstxt.Parse(string(body), h)
	rs, delay := h.global, h.globalDelay
	if h.everSpecific {
		rs, delay = h.specific, h.specificDelay
	}
	return compile(rs, delay)
}

// compile gives collected rules the invariants every Rules has, whether they
// were parsed or restored: distinct, at most maxRules, in matching order.
func compile(rs []rule, delay time.Duration) Rules {
	rs = distinct(rs)
	if len(rs) > maxRules {
		return Rules{tooMany: true, Delay: delay}
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if len(rs[i].pattern) != len(rs[j].pattern) {
			return len(rs[i].pattern) > len(rs[j].pattern)
		}
		return rs[i].allow && !rs[j].allow
	})
	return Rules{rules: rs, Delay: delay}
}

// distinct drops repeated rules, keeping the first of each.
func distinct(rs []rule) []rule {
	seen := make(map[rule]struct{}, len(rs))
	out := rs[:0]
	for _, r := range rs {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			out = append(out, r)
		}
	}
	return out
}

// Allowed reports whether path (with query) may be fetched, and the pattern
// of the rule that decided, "" when none matched.
func (r Rules) Allowed(path string) (bool, string) {
	if r.tooMany {
		return false, ""
	}
	path = normalizePath(path)
	var pos []int
	for _, rl := range r.rules {
		if !strings.ContainsAny(rl.pattern, "*$") {
			if strings.HasPrefix(path, rl.pattern) {
				return rl.allow, rl.pattern
			}
			continue
		}
		if pos == nil {
			pos = make([]int, len(path)+1)
		}
		if matches(path, rl.pattern, pos) {
			return rl.allow, rl.pattern
		}
	}
	return true, ""
}

// Size approximates the memory the rules hold, in bytes.
func (r Rules) Size() int {
	n := rulesOverhead
	for _, rl := range r.rules {
		n += len(rl.pattern) + ruleOverhead
	}
	return n
}

// matches is grobotstxt.Matches (Google's algorithm: * matches any run, $ at
// the end anchors it), but with pos, of length len(path)+1, passed in so one
// request allocates it once, not once per rule.
func matches(path, pattern string, pos []int) bool {
	pos[0] = 0
	n := 1
	for i := range len(pattern) {
		switch {
		case pattern[i] == '$' && i+1 == len(pattern):
			return pos[n-1] == len(path)
		case pattern[i] == '*':
			n = len(path) - pos[0] + 1
			for j := 1; j < n; j++ {
				pos[j] = pos[j-1] + 1
			}
		default:
			m := 0
			for j := range n {
				if pos[j] < len(path) && path[pos[j]] == pattern[i] {
					pos[m] = pos[j] + 1
					m++
				}
			}
			if n = m; n == 0 {
				return false
			}
		}
	}
	return true
}

// collector mirrors grobotstxt.RobotsMatcher's group tracking, keeping the
// rules instead of matching one path.
type collector struct {
	agent                         string
	inGlobal, inSpecific, sawRule bool
	everSpecific                  bool
	global, specific              []rule
	globalDelay, specificDelay    time.Duration
}

func (c *collector) HandleRobotsStart() {}
func (c *collector) HandleRobotsEnd()   {}

func (c *collector) HandleUserAgent(_ int, ua string) {
	if c.sawRule {
		c.inGlobal, c.inSpecific, c.sawRule = false, false, false
	}
	if ua == "*" || (strings.HasPrefix(ua, "*") && isSpace(ua[1])) {
		c.inGlobal = true
		return
	}
	if strings.EqualFold(token(ua), c.agent) {
		c.inSpecific, c.everSpecific = true, true
	}
}

func (c *collector) HandleAllow(_ int, v string)    { c.add(v, true) }
func (c *collector) HandleDisallow(_ int, v string) { c.add(v, false) }

func (c *collector) HandleSitemap(int, string) {}

// HandleUnknownAction reads Crawl-delay, which grobotstxt doesn't know. It
// doesn't end a group, as in Google's parser, and the largest value wins.
func (c *collector) HandleUnknownAction(_ int, action, value string) {
	if !strings.EqualFold(action, "crawl-delay") || (!c.inGlobal && !c.inSpecific) {
		return
	}
	s, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(s) || math.IsInf(s, 0) || s <= 0 {
		return
	}
	d := delayLimit
	if s < delayLimit.Seconds() {
		d = time.Duration(s * float64(time.Second))
	}
	if c.inSpecific {
		c.specificDelay = max(c.specificDelay, d)
	} else {
		c.globalDelay = max(c.globalDelay, d)
	}
}

// token cuts a User-agent value at the first character outside an RFC 9309
// product token, as Google's parser does, so "ExampleBot/1.0" and
// "ExampleBot2" name ExampleBot.
func token(ua string) string {
	for i := range len(ua) {
		if c := ua[i]; !tokenChar(c) {
			return ua[:i]
		}
	}
	return ua
}

func (c *collector) add(pattern string, allow bool) {
	if !c.inGlobal && !c.inSpecific {
		return
	}
	c.sawRule = true
	// An empty pattern matches nothing (RFC 9309 2.2.2).
	if pattern == "" {
		return
	}
	// Clone: grobotstxt hands out substrings of the whole body, which a
	// kept pattern would hold in memory long after the cache counted it.
	r := rule{pattern: strings.Clone(normalizePattern(repairEscapes(pattern))), allow: allow}
	if c.inSpecific {
		c.specific = append(c.specific, r)
	} else {
		c.global = append(c.global, r)
	}
}

func tokenChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || c == '-'
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' }
