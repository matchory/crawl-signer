package main

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"

	"github.com/matchory/crawl-signer/internal/sign"
)

// jsonLogger writes each log record to w as one JSON object, with the keys
// time, level and msg, then the record's own.
func jsonLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }

// loggedBackend logs when a key starts failing to sign and when it works
// again: once per change, not once per request, so an outage of Transit is
// one line with its cause.
type loggedBackend struct {
	sign.Backend
	key     string
	failing atomic.Bool
}

func logged(b sign.Backend, key string) *loggedBackend {
	return &loggedBackend{Backend: b, key: key}
}

func (b *loggedBackend) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	sig, err := b.Backend.Sign(ctx, msg)
	switch {
	case err != nil && b.failing.CompareAndSwap(false, true):
		slog.Warn("signing fails; requests without a cached signature are refused",
			"key", b.key, "err", err)
	case err == nil && b.failing.CompareAndSwap(true, false):
		slog.Info("signing works again", "key", b.key)
	}
	return sig, err
}
