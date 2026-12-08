package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/state"
)

// stateUnit is how often the state file is written while crawl-signer
// runs, at most.
const stateUnit = 10 * time.Second

// copiesEvery is the least time between two writes for changed copies
// alone: with a large cache, a write every tick would be megabytes a
// second for nothing a hold needs.
const copiesEvery = time.Minute

// persister keeps the cache's and the pacer's state in the state file.
type persister struct {
	store *state.Store
	cache *robots.Cache
	pacer *robots.Pacer
	m     *metrics.Metrics
	path  string
	agent string
	// What the state file's pacing is read against.
	maxDelay time.Duration
	now      func() time.Time
	// What the last write that replaced the file held, so a tick writes only
	// for a change, and a write for a hold alone reuses the copies instead of
	// taking the cache's lock for a snapshot of them.
	holds      map[string]time.Time
	generation uint64
	copies     []robots.Copy
	copiesAt   time.Time
}

// openState restores from cfg.StateFile and writes the startup snapshot;
// nil, nil without a state_file.
func openState(
	cfg config.Config,
	cache *robots.Cache,
	pacer *robots.Pacer,
	m *metrics.Metrics,
	now func() time.Time,
) (*persister, error) {
	if cfg.StateFile == "" {
		return nil, nil //nolint:nilnil // without a state_file there is nothing to keep, and no error.
	}
	store, err := state.Open(cfg.StateFile, state.Limit(cfg.RobotsCacheBytes))
	if err != nil {
		return nil, fmt.Errorf("state_file %s: %w", cfg.StateFile, err)
	}
	p := &persister{
		store:    store,
		cache:    cache,
		pacer:    pacer,
		m:        m,
		path:     cfg.StateFile,
		agent:    cfg.RobotsAgent,
		maxDelay: time.Duration(cfg.MaxCrawlDelaySeconds) * time.Second,
		now:      now,
	}

	f, found, err := store.Read()
	switch {
	case errors.Is(err, state.ErrBad):
		slog.Warn("state_file's contents are ignored", "path", cfg.StateFile, "err", err)
	case err != nil:
		p.release()
		return nil, fmt.Errorf("state_file %s: %w", cfg.StateFile, err)
	case found:
		p.restore(f, now())
	}

	// Replaces a clean snapshot, so a crash before the next write can't
	// restore pacing older than this run's requests. Not durable is not
	// enough: a power loss could bring the clean snapshot back.
	if err := p.write(now(), false, true); err != nil {
		p.release()
		return nil, fmt.Errorf("state_file %s: %w", cfg.StateFile, err)
	}
	return p, nil
}

// restore takes up f: holds always, as they only make crawl-signer more
// cautious; pacing only from a recent clean snapshot, which has every request
// let through, and from when its run paced the origins it has none for;
// copies only if parsed as this crawl-signer would parse them.
func (p *persister) restore(f state.File, now time.Time) {
	paced, reason := 0, ""
	switch {
	case !f.Clean:
		reason = "crash snapshot"
	case now.Sub(f.Written) >= p.maxDelay:
		// It may predate a run without the file, whose requests it lacks;
		// and its last requests are past the cap anyway.
		reason = "older than max_crawl_delay_seconds"
	case f.MaxCrawlDelay < p.maxDelay:
		// An origin the old cap forgot may be within the new one.
		paced = p.pacer.RestoreLast(f.Last, time.Time{})
		reason = "written under a lower max_crawl_delay_seconds"
	default:
		paced = p.pacer.RestoreLast(f.Last, f.Unseen)
	}
	holds := p.pacer.RestoreHolds(f.Holds)

	copies := 0
	if f.RobotsAgent == p.agent && f.CrawlSigner == version {
		copies = p.cache.Restore(f.Copies, f.Written)
	}

	attrs := []any{
		"clean", f.Clean, "paced", paced, "holds", holds, "copies", copies,
	}
	if reason != "" {
		attrs = append(attrs, "pacing", reason)
	}
	slog.Info("state restored", attrs...)
}

// tick is the periodic write, when due: for a new or longer hold at once, for
// changed copies once copiesEvery has passed since copies were last written.
// A hold that has only ended is no change: the file's copy of it has ended
// too.
func (p *persister) tick() {
	now := p.now()
	copies := p.cache.Generation() != p.generation && now.Sub(p.copiesAt) >= copiesEvery
	if !copies && !newHold(p.pacer.Holds(), p.holds) {
		return
	}
	err := p.write(now, false, copies)
	switch {
	case errors.Is(err, state.ErrNotDurable):
		slog.Warn("state_file written, but a power loss may undo it", "path", p.path, "err", err)
	case err != nil:
		slog.Error("state_file not written; the next tick tries again",
			"path", p.path, "err", err)
	}
}

// newHold says whether holds has a hold that written lacks or ends earlier.
func newHold(holds, written map[string]time.Time) bool {
	for k, t := range holds {
		if w, ok := written[k]; !ok || !w.Equal(t) {
			return true
		}
	}
	return false
}

// start ticks every stateUnit from a goroutine of its own, off the request path,
// and returns what stops it: with clean, after the last tick, the shutdown
// write follows; without, the lock is released and the file left as after a
// crash. Only the first call of what it returns does anything, so a deferred
// one may follow a graceful one. A nil p has nothing to start.
func (p *persister) start(ctx context.Context) func(clean bool) {
	if p == nil {
		return func(bool) {}
	}
	// Its own cancel: ticks go on while the servers stop after ctx ends.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(stateUnit)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.tick()
			}
		}
	}()
	stopped := false
	return func(clean bool) {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-done
		if clean {
			p.shutdown(p.now())
		} else {
			p.release()
		}
	}
}

// shutdown closes the pacer, writes clean, closes the store.
func (p *persister) shutdown(now time.Time) {
	// A handler still running after a forced stop can then let no request
	// out that the snapshot misses.
	p.pacer.Close()
	err := p.write(now, true, true)
	switch {
	case errors.Is(err, state.ErrNotDurable):
		slog.Warn("state_file written at shutdown, but a power loss may undo it",
			"path", p.path, "err", err)
	case err != nil:
		slog.Error("state_file not written at shutdown; the next start restores no pacing",
			"path", p.path, "err", err)
	}
	p.release()
}

// release closes the store without a write: the file keeps its last
// snapshot, which is never clean, as after a crash. Call it, or shutdown,
// once.
func (p *persister) release() {
	if err := p.store.Close(); err != nil {
		slog.Warn("state_file's lock not released", "path", p.path, "err", err)
	}
}

// write replaces the file with a snapshot of the cache and the pacer;
// pacing only in a clean one, as only a clean one's pacing is read. Without
// copies, it writes the copies of the last write that had them. An error
// wrapping state.ErrNotDurable has replaced the file all the same.
func (p *persister) write(now time.Time, clean, copies bool) error {
	holds := p.pacer.Holds()
	generation, snapshot := p.generation, p.copies
	if copies {
		// Before the copies are taken, so a change meanwhile is written next.
		generation = p.cache.Generation()
		snapshot = p.cache.Snapshot()
	}
	f := state.File{
		Clean:         clean,
		Written:       now,
		MaxCrawlDelay: p.maxDelay,
		RobotsAgent:   p.agent,
		CrawlSigner:   version,
		Holds:         holds,
		Copies:        snapshot,
	}
	if clean {
		f.Last, f.Unseen = p.pacer.Last(), p.pacer.Unseen()
	}
	w, err := p.store.Write(f)
	p.m.StateWrite(err == nil)
	if err != nil && !errors.Is(err, state.ErrNotDurable) {
		return err
	}
	if w.Dropped > 0 {
		p.m.StateDropped(w.Dropped)
		slog.Warn("state_file left out entries to fit its size bound", "dropped", w.Dropped)
	}
	// Only the holds the file has: one left out is written again at the
	// next tick.
	p.holds = w.Holds
	if copies {
		p.generation, p.copies, p.copiesAt = generation, snapshot, now
	}
	return err
}
