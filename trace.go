package smtpd

import (
	"context"
	"log/slog"
	"runtime/debug"
)

// TraceLine is one line of a session, as a Trace hook of a Middleware sees
// it.
type TraceLine struct {
	// FromClient is true for a command that the server read, and false for a
	// line of a reply that the server wrote.
	FromClient bool

	// Text is the line without its CRLF. The line of a reply is as the server
	// wrote it, and it starts with its code, such as "250 2.1.0 Go ahead" or
	// "250-PIPELINING".
	//
	// A command is as the log writes it: without the white space at its
	// ends, as the server reads the command. The server replaces the
	// credentials of AUTH, and a command whose verb it does not know, with
	// "[redacted]". A command of AUTH with credentials keeps its verb and its
	// mechanism, with one space between them.
	Text string
}

// trace gives line to every Trace hook. Each hook gets a recovery of its own:
// the reply that a panic in the session causes runs through here as well, so
// a panic here must not reach the recovery of the session.
func (srv *Server) trace(ctx context.Context, peer Peer, line TraceLine) {
	for _, h := range srv.tracers {
		callTrace(ctx, h, peer, line)
	}
}

// callTrace runs one Trace hook, and writes a panic in it to the log.
func callTrace(ctx context.Context, h func(context.Context, Peer, TraceLine), peer Peer, line TraceLine) {
	defer func() {
		if v := recover(); v != nil {
			LoggerFromContext(ctx).ErrorContext(ctx, "recovered a panic in a Trace hook",
				slog.Any("panic", v),
				slog.String("stack", string(debug.Stack())),
			)
		}
	}()

	h(ctx, peer, line)
}
