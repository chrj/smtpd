package smtptest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/chrj/smtpd/v2"
)

// Phase is the point of a session where a Fault applies.
type Phase int

const (
	// AtConnect is the greeting. A Reply there replaces the greeting, and the
	// server closes the connection after it. Server.Dial waits 10 seconds for
	// the greeting, so a longer Delay there makes Dial panic. A client under
	// test opens its connection with DialContext, or to Addr.
	AtConnect Phase = iota + 1

	// AtHelo is the reply to HELO, EHLO and LHLO.
	AtHelo

	// AtAuth is the reply to AUTH. A Reply there counts as a failed attempt,
	// so the server closes the session at Config.MaxAuthAttempts.
	//
	// A fault at AtAuth adds an Authenticate hook, and the server offers AUTH
	// when it has one. Without an Authenticate hook of the test, the server
	// then takes every user name and password where the fault does not
	// apply.
	AtAuth

	// AtMail is the reply to MAIL FROM.
	AtMail

	// AtRcpt is the reply to RCPT TO.
	AtRcpt

	// AtData is the reply to DATA, in the place of 354, and to the first BDAT
	// chunk of a message. The message has not arrived at this point.
	AtData

	// AtMessage is the reply at the end of the message: after the final dot
	// of DATA, or to BDAT LAST. The fault reads the message before it applies,
	// and the handlers after it read the same bytes.
	AtMessage

	// AtQuit is the reply to QUIT, in the place of 221. The session ends
	// after QUIT, whatever the fault gives. A Delay there makes a slow 221. A
	// Reply stands for a server that answers QUIT with an error, and
	// smtpd.ErrDropConnection for one that closes the connection without
	// the 221.
	AtQuit
)

// String gives the name of the constant, such as "AtRcpt".
func (p Phase) String() string {
	switch p {
	case AtConnect:
		return "AtConnect"
	case AtHelo:
		return "AtHelo"
	case AtAuth:
		return "AtAuth"
	case AtMail:
		return "AtMail"
	case AtRcpt:
		return "AtRcpt"
	case AtData:
		return "AtData"
	case AtMessage:
		return "AtMessage"
	case AtQuit:
		return "AtQuit"
	}
	return fmt.Sprintf("Phase(%d)", int(p))
}

// Fault changes the reply of the server at one phase of a session. Use it to
// test how a client handles an error reply, a slow server, or an error that
// goes away after a number of tries.
type Fault struct {
	// At is the phase of the fault. It is required.
	At Phase

	// Addr limits a fault at AtMail or AtRcpt to one address, as the client
	// wrote it in the command. The empty string means every address.
	Addr string

	// Delay is the time that the server waits before it replies. The wait
	// ends early when the session ends, and Server.Close ends a session
	// that waits after five seconds. On a pipe server inside a
	// testing/synctest bubble, it is time of the fake clock.
	Delay time.Duration

	// Reply is the reply of the server in the place of the normal one. Use
	// an smtpd.Error, which gives the code, the enhanced status code and the
	// text. Any other error gets 451 4.3.0, and the server writes it to the
	// log.
	//
	// A nil Reply keeps the normal reply, so a fault with a Delay alone only
	// slows the server down. A Reply with the code 421 also ends the
	// session after the command, as the server does for every 421. A Reply
	// of smtpd.ErrDropConnection closes the connection with no reply.
	Reply error

	// Times is the number of tries that the fault applies to, over all the
	// sessions that the Middleware of the Inject call sees. After that, this
	// fault no longer applies. The server then replies as normal, unless
	// another fault at the same phase applies. Zero means no limit.
	//
	// Each call of Inject has counts of its own. A Middleware that two
	// servers use shares its counts between them, so call Inject once for
	// each server.
	//
	// Times and After count the tries that reach the fault: the commands at
	// its phase, for its Addr if it has one, that no fault before it in the
	// same phase answered with a Reply.
	Times int

	// After is the number of tries that the fault lets pass before it
	// applies. Zero means that it applies from the first try. With both, the
	// fault applies to the tries from After+1 to After+Times, and with Times
	// zero, to every try after After: a client that keeps its connection can
	// send two messages, and the third gets the Reply.
	After int
}

// Inject returns a Middleware that applies faults to the sessions of a
// server. Register it with Use before a Start method:
//
//	srv := smtptest.NewUnstartedServer(rec.Handler)
//	srv.Config.Use(smtptest.Inject(
//		smtptest.Fault{At: smtptest.AtRcpt, Addr: "unknown@example.net",
//			Reply: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"}},
//		smtptest.Fault{At: smtptest.AtMessage, Times: 2,
//			Reply: smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}},
//	))
//	srv.Start()
//
// The faults of one phase apply in the order of the arguments. Each fault
// that applies waits for its Delay, and the first one with a Reply gives the
// reply. A fault runs after the checks of the server for the command. So a
// command that the server refuses, such as RCPT TO before MAIL FROM, gets the
// reply of the server, and it does not count for Times.
//
// Inject panics on a fault without a valid phase, on an Addr at a phase other
// than AtMail and AtRcpt, and on a Delay, Times or After below zero.
func Inject(faults ...Fault) smtpd.Middleware {
	byPhase := make(map[Phase][]*fault)
	for i, f := range faults {
		if err := f.validate(); err != nil {
			panic(fmt.Sprintf("smtptest: Inject: fault %d: %v", i, err))
		}
		byPhase[f.At] = append(byPhase[f.At], &fault{Fault: f})
	}

	var m smtpd.Middleware

	if fs := byPhase[AtConnect]; fs != nil {
		m.CheckConnection = func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
			return ctx, apply(ctx, fs, "")
		}
	}
	if fs := byPhase[AtHelo]; fs != nil {
		m.CheckHelo = func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
			return ctx, apply(ctx, fs, "")
		}
	}
	if fs := byPhase[AtAuth]; fs != nil {
		m.Authenticate = func(ctx context.Context, _ smtpd.Peer, _, _ string) (context.Context, error) {
			return ctx, apply(ctx, fs, "")
		}
	}
	if fs := byPhase[AtMail]; fs != nil {
		m.CheckSender = func(ctx context.Context, _ smtpd.Peer, addr string) (context.Context, error) {
			return ctx, apply(ctx, fs, addr)
		}
	}
	if fs := byPhase[AtRcpt]; fs != nil {
		m.CheckRecipient = func(ctx context.Context, _ smtpd.Peer, addr string) (context.Context, error) {
			return ctx, apply(ctx, fs, addr)
		}
	}
	if fs := byPhase[AtData]; fs != nil {
		m.CheckDataPreflight = func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
			return ctx, apply(ctx, fs, "")
		}
	}
	if fs := byPhase[AtMessage]; fs != nil {
		m.Handler = func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			// The reply comes at the end of the message, so read it first.
			// The handlers after this one read the same bytes.
			data, err := io.ReadAll(env.Data)
			if err != nil {
				return ctx, fmt.Errorf("smtptest: read the message from %v for a fault at AtMessage: %w", peer.Addr, err)
			}
			if err := env.Data.Close(); err != nil {
				return ctx, fmt.Errorf("smtptest: close the message from %v for a fault at AtMessage: %w", peer.Addr, err)
			}
			env.Data = io.NopCloser(bytes.NewReader(data))

			return ctx, apply(ctx, fs, "")
		}
	}
	if fs := byPhase[AtQuit]; fs != nil {
		m.Quit = func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
			return ctx, apply(ctx, fs, "")
		}
	}

	return m
}

// validate returns the error of a Fault that Inject cannot apply.
func (f Fault) validate() error {
	if f.At < AtConnect || f.At > AtQuit {
		return fmt.Errorf("field At is %v, want a phase from AtConnect to AtQuit", f.At)
	}
	if f.Addr != "" && f.At != AtMail && f.At != AtRcpt {
		return fmt.Errorf("field Addr applies only at AtMail and AtRcpt, not at %v", f.At)
	}
	if f.Delay < 0 {
		return fmt.Errorf("field Delay is %v, want zero or more", f.Delay)
	}
	if f.Times < 0 {
		return fmt.Errorf("field Times is %d, want zero or more", f.Times)
	}
	if f.After < 0 {
		return fmt.Errorf("field After is %d, want zero or more", f.After)
	}
	return nil
}

// fault is a Fault and the count of the tries that reached it.
type fault struct {
	Fault
	seen atomic.Int64
}

// take reports whether the fault applies to a command for addr. It counts
// every try that reaches it and matches Addr, so that After and Times count
// the same tries.
func (f *fault) take(addr string) bool {
	if f.Addr != "" && f.Addr != addr {
		return false
	}

	// Without limits the fault applies to every try, and it needs no count.
	if f.After == 0 && f.Times == 0 {
		return true
	}

	try := f.seen.Add(1)
	if try <= int64(f.After) {
		return false
	}

	// try-After is at least 1 here, and it does not overflow, where
	// After+Times can for large values of both.
	return f.Times == 0 || try-int64(f.After) <= int64(f.Times)
}

// apply runs the faults of one phase, in order, for a command for addr. It
// returns the first Reply, or the error of ctx when the session ends during a
// delay.
func apply(ctx context.Context, faults []*fault, addr string) error {
	for _, f := range faults {
		if !f.take(addr) {
			continue
		}
		if err := sleep(ctx, f.Delay); err != nil {
			return fmt.Errorf("smtptest: the session ended during the delay of a fault at %v: %w", f.At, err)
		}
		if f.Reply != nil {
			return f.Reply
		}
	}
	return nil
}

// sleep waits for d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}

	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
