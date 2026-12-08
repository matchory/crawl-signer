package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/matchory/crawl-signer/internal/robots"
)

// allOrigins, in place of an origin, asks for every cached robots.txt.
const allOrigins = "*"

// errRobotsOff answers a refresh when skip_robots_txt is set.
var errRobotsOff = errors.New("robots.txt is off: skip_robots_txt is set")

// heldError answers a refresh of an origin that asked for no request for
// this long yet: a fetch an operator asks for waits as a caller's does.
type heldError time.Duration

func (e heldError) Error() string {
	return fmt.Sprintf("the origin asked for a pause: %d seconds are left", e.seconds())
}

func (e heldError) seconds() int { return int(math.Ceil(time.Duration(e).Seconds())) }

// refresher fetches robots.txt again when an operator asks: with
// -refresh-robots, on the admin listener, or with SIGUSR1.
type refresher struct {
	cache *robots.Cache
	pacer interface {
		Held(ctx context.Context, o robots.Origin) (time.Duration, error)
	}
	// off is skip_robots_txt: there is nothing to refresh.
	off bool
}

// refreshWait is how long the admin listener waits for a fetch: less than
// the time its server gives a response.
const refreshWait = 8 * time.Second

// ServeHTTP answers POST /robots/refresh?origin=<origin> on the admin
// listener: 204 when the robots.txt was fetched again, otherwise why not.
func (r refresher) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "use POST", http.StatusMethodNotAllowed)

		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), refreshWait)
	defer cancel()
	err := r.refresh(ctx, req.URL.Query().Get("origin"))
	var held heldError
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, robots.ErrOrigin):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, robots.ErrTooSoon):
		w.Header().Set("Retry-After", "60")
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.As(err, &held):
		w.Header().Set("Retry-After", strconv.Itoa(held.seconds()))
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, errRobotsOff):
		http.Error(w, err.Error(), http.StatusConflict)
	// The wait ran out, not the fetch: one that timed out itself is over.
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		http.Error(w, err.Error()+"; the fetch carries on", http.StatusGatewayTimeout)
	default:
		http.Error(w, err.Error(), http.StatusBadGateway)
	}
}

// refresh fetches origin's robots.txt now, or, for allOrigins, makes every
// cached one due at its origin's next request.
func (r refresher) refresh(ctx context.Context, origin string) error {
	if r.off {
		return errRobotsOff
	}
	if origin == allOrigins {
		n, err := r.cache.ExpireAll()
		if err != nil {
			return err
		}
		slog.Info(
			"every cached robots.txt is fetched again at its origin's next request",
			"origins",
			n,
		)

		return nil
	}
	o, ok := robots.ParseOrigin(origin)
	if !ok {
		return fmt.Errorf("%q: %w", origin, robots.ErrOrigin)
	}
	d, err := r.pacer.Held(ctx, o)
	if err != nil {
		return fmt.Errorf("robots.txt of %s: %w", o.Scheme+"://"+o.Authority, err)
	}
	if d > 0 {
		return fmt.Errorf("robots.txt of %s: %w", o.Scheme+"://"+o.Authority, heldError(d))
	}
	if err := r.cache.Refresh(ctx, o); err != nil {
		return err
	}
	slog.Info("robots.txt fetched again", "origin", o.Scheme+"://"+o.Authority)

	return nil
}

// refreshMethod is the gRPC method -refresh-robots calls on the socket
// crawl-signer listens on. It is crawl-signer's own, between two runs of
// the same binary: the request is the origin as a string, the response is
// empty, and the status says why nothing was fetched.
const refreshMethod = "/crawlsigner.v1.Robots/Refresh"

type robotsServer interface {
	refresh(ctx context.Context, origin string) error
}

var robotsService = grpc.ServiceDesc{
	ServiceName: "crawlsigner.v1.Robots",
	HandlerType: (*robotsServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "Refresh",
			Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var origin wrapperspb.StringValue
				if err := dec(&origin); err != nil {
					return nil, err
				}
				r, _ := srv.(robotsServer)
				if err := r.refresh(ctx, origin.GetValue()); err != nil {
					return nil, status.Error(refreshCode(err), err.Error())
				}

				return &emptypb.Empty{}, nil
			},
		},
	},
}

func refreshCode(err error) codes.Code {
	switch {
	case errors.Is(err, robots.ErrOrigin):
		return codes.InvalidArgument
	case errors.Is(err, robots.ErrTooSoon), errors.As(err, new(heldError)):
		return codes.ResourceExhausted
	case errors.Is(err, errRobotsOff):
		return codes.FailedPrecondition
	}

	return codes.Unavailable
}

// refreshRobots asks the crawl-signer that listens on socket, or the one
// that path configures, to fetch origin's robots.txt again, and says what
// came of it.
func refreshRobots(path, socket, origin string) error {
	conn, err := dial(path, socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Longer than a fetch may take, so its own error comes back.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := conn.Invoke(
		ctx,
		refreshMethod,
		wrapperspb.String(origin),
		&emptypb.Empty{},
	); err != nil {
		return errors.New(status.Convert(err).Message())
	}
	if origin == allOrigins {
		fmt.Println("every cached robots.txt is fetched again at its origin's next request")
	} else {
		fmt.Println("robots.txt of", origin, "fetched again")
	}

	return nil
}
