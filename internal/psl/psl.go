// Package psl names the registrable domain of a host from a Public Suffix
// List file that is read at run time and re-read when it changes.
package psl

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/weppos/publicsuffix-go/publicsuffix"
)

// List is a Public Suffix List loaded from a file, private section included,
// so a name under a private suffix such as a storage bucket is its own
// domain.
type List struct {
	path string

	mu    sync.RWMutex
	rules *publicsuffix.List
	mtime time.Time
}

var errIncomplete = errors.New("public suffix list is incomplete")

// Load reads the list at path.
func Load(path string) (*List, error) {
	l := &List{path: path}
	if err := l.reload(); err != nil {
		return nil, err
	}

	return l, nil
}

// Watch re-reads the list every interval while its file's mtime differs from
// the one last loaded, until ctx ends. A list that fails to load keeps the
// previous one in use, and is retried at the next check.
func (l *List) Watch(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := l.reloadIfChanged(); err != nil {
				log.Printf("public suffix list: %v; keeping the previous list", err)
			}
		}
	}
}

// Domain returns the domain a cooldown for host covers: its registrable
// domain, or an address literal itself. When host is itself a public suffix,
// as with path-style storage URLs, it is host and the first segment of path
// ("s3.amazonaws.com/bucket"); without one there is no domain short of the
// whole suffix, and Domain fails. host is lowercase, without port or
// trailing dot.
func (l *List) Domain(host, path string) (string, error) {
	if host == "" {
		return "", errors.New("no host")
	}

	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return host, nil
	}

	l.mu.RLock()
	rules := l.rules
	l.mu.RUnlock()

	d, err := publicsuffix.DomainFromListWithOptions(rules, host, publicsuffix.DefaultFindOptions)
	if err == nil {
		return d, nil
	}

	// The default rule "*" makes every other name registrable, so host is
	// a public suffix here.
	path, _, _ = strings.Cut(path, "?")
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")

	if seg == "" {
		return "", fmt.Errorf(
			"%s is a public suffix and %q names no first path segment",
			host,
			path,
		)
	}

	return host + "/" + seg, nil
}

func (l *List) reloadIfChanged() error {
	fi, err := os.Stat(l.path)
	if err != nil {
		return err
	}

	l.mu.RLock()
	same := fi.ModTime().Equal(l.mtime)
	l.mu.RUnlock()

	if same {
		return nil
	}

	return l.reload()
}

// reload refuses a file without both sections and the end marker, so a file
// caught mid-write never replaces a good list.
func (l *List) reload() error {
	fi, err := os.Stat(l.path)
	if err != nil {
		return err
	}

	b, err := os.ReadFile(l.path)
	if err != nil {
		return err
	}

	src := string(b)
	for _, m := range []string{
		"===BEGIN ICANN DOMAINS===",
		"===BEGIN PRIVATE DOMAINS===",
		"===END PRIVATE DOMAINS===",
	} {
		if !strings.Contains(src, m) {
			return fmt.Errorf("%s: %w", l.path, errIncomplete)
		}
	}

	rules, err := publicsuffix.NewListFromString(
		src,
		&publicsuffix.ParserOption{PrivateDomains: true},
	)
	if err != nil {
		return fmt.Errorf("%s: %w", l.path, err)
	}

	if rules.Size() == 0 {
		return fmt.Errorf("%s: %w", l.path, errIncomplete)
	}

	l.mu.Lock()
	l.rules, l.mtime = rules, fi.ModTime()
	l.mu.Unlock()

	return nil
}
