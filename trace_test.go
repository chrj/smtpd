package smtpd_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// traceRecorder keeps the lines that a Trace hook gets.
type traceRecorder struct {
	mu    sync.Mutex
	lines []smtpd.TraceLine
}

func (r *traceRecorder) middleware() smtpd.Middleware {
	return smtpd.Middleware{
		Trace: func(_ context.Context, _ smtpd.Peer, line smtpd.TraceLine) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.lines = append(r.lines, line)
		},
	}
}

func (r *traceRecorder) all() []smtpd.TraceLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]smtpd.TraceLine(nil), r.lines...)
}

// waitSessionEnd waits until the first session of ts ended, so that the
// trace of it is complete.
func waitSessionEnd(t *testing.T, ts *smtptest.Server) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := ts.WaitSessions(ctx, 1); err != nil {
		t.Fatalf("wait for the end of the session: %v", err)
	}
}

// TestTraceSession follows a short session. Trace gets each command and each
// reply line in the order of the session, as they went over the connection.
func TestTraceSession(t *testing.T) {
	t.Parallel()

	rec := &traceRecorder{}
	ts := runserver(t, &smtpd.Server{Hostname: "mx.example.org", Logger: testLogger(t)}, rec.middleware())

	c := dialRaw(t, ts.Addr)
	for _, cmd := range []string{"HELO client.example.org", "MAIL FROM:<sender@example.org>", "RSET", "QUIT"} {
		c.send("%s", cmd)
	}
	waitSessionEnd(t, ts)

	want := []smtpd.TraceLine{
		{FromClient: false, Text: "220 mx.example.org ESMTP ready."},
		{FromClient: true, Text: "HELO client.example.org"},
		{FromClient: false, Text: "250 Go ahead"},
		{FromClient: true, Text: "MAIL FROM:<sender@example.org>"},
		{FromClient: false, Text: "250 Go ahead"},
		{FromClient: true, Text: "RSET"},
		{FromClient: false, Text: "250 Go ahead"},
		{FromClient: true, Text: "QUIT"},
		{FromClient: false, Text: "221 OK, bye"},
	}
	if got := rec.all(); !reflect.DeepEqual(got, want) {
		t.Errorf("trace:\ngot  %+v\nwant %+v", got, want)
	}
}

// TestTraceTrimsTheEndsOfACommand covers a command with white space at its
// ends. The server reads the command without it, and Trace gets the command
// as the server reads it.
func TestTraceTrimsTheEndsOfACommand(t *testing.T) {
	t.Parallel()

	rec := &traceRecorder{}
	ts := runserver(t, &smtpd.Server{Hostname: "mx.example.org", Logger: testLogger(t)}, rec.middleware())

	c := dialRaw(t, ts.Addr)
	if reply := c.send(" \tNOOP \t"); reply != "250 Go ahead" {
		t.Errorf("NOOP reply = %q, want %q", reply, "250 Go ahead")
	}
	c.send("QUIT")
	waitSessionEnd(t, ts)

	var commands []string
	for _, l := range rec.all() {
		if l.FromClient {
			commands = append(commands, l.Text)
		}
	}
	if want := []string{"NOOP", "QUIT"}; !reflect.DeepEqual(commands, want) {
		t.Errorf("commands: got %q, want %q", commands, want)
	}
}

// TestTraceEHLOLines covers a reply of several lines. Each line reaches Trace
// with its code and its mark: a hyphen on every line but the last.
func TestTraceEHLOLines(t *testing.T) {
	t.Parallel()

	rec := &traceRecorder{}
	ts := runserver(t, &smtpd.Server{Hostname: "mx.example.org", Logger: testLogger(t)}, rec.middleware())

	c := dialRaw(t, ts.Addr)
	c.send("EHLO client.example.org")
	c.send("QUIT")
	waitSessionEnd(t, ts)

	var reply []string
	for _, l := range rec.all() {
		if !l.FromClient && strings.HasPrefix(l.Text, "250") {
			reply = append(reply, l.Text)
		}
	}
	if len(reply) < 2 {
		t.Fatalf("EHLO reply: got %q, want several lines", reply)
	}
	if reply[0] != "250-mx.example.org" {
		t.Errorf("first line: got %q, want %q", reply[0], "250-mx.example.org")
	}
	for _, line := range reply[1 : len(reply)-1] {
		if !strings.HasPrefix(line, "250-") {
			t.Errorf("middle line %q, want the mark 250-", line)
		}
	}
	if last := reply[len(reply)-1]; !strings.HasPrefix(last, "250 ") {
		t.Errorf("last line %q, want the mark 250 and a space", last)
	}
}

// TestTraceRedactsCredentials covers the credentials of AUTH. The server has
// no Authenticate hook, so it refuses AUTH, and the client sends its
// credentials anyway. Trace gets them replaced, as the log does: the inline
// form on the command line, and the lines that the session reads as commands
// after the refusal.
//
// The LOGIN credentials here are base64 that reads as commands of the server,
// NOOP and RSET. Only the count of lines after the refusal replaces those, and
// the second one shows that the log and Trace share one count.
func TestTraceRedactsCredentials(t *testing.T) {
	t.Parallel()

	plain := base64.StdEncoding.EncodeToString([]byte("\x00joe\x00secret"))

	tests := []struct {
		name string
		send []string
		want []string
	}{
		{
			name: "PLAIN on the command line",
			send: []string{"AUTH PLAIN " + plain},
			want: []string{"EHLO client.example.org", "AUTH PLAIN [redacted]"},
		},
		{
			name: "LOGIN on lines of their own",
			send: []string{"AUTH LOGIN", "NOOP", "RSET"},
			want: []string{"EHLO client.example.org", "AUTH LOGIN", "[redacted]", "[redacted]"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &traceRecorder{}
			ts := runserver(t, &smtpd.Server{Hostname: "mx.example.org", Logger: testLogger(t)}, rec.middleware())

			c := dialRaw(t, ts.Addr)
			c.send("EHLO client.example.org")
			for _, line := range tc.send {
				c.send("%s", line)
			}
			_ = c.conn.Close()
			waitSessionEnd(t, ts)

			var commands []string
			for _, l := range rec.all() {
				if l.FromClient {
					commands = append(commands, l.Text)
				}
				if strings.Contains(l.Text, plain) {
					t.Errorf("trace line %q holds the credentials %q", l.Text, plain)
				}
			}
			if !reflect.DeepEqual(commands, tc.want) {
				t.Errorf("commands: got %q, want %q", commands, tc.want)
			}
		})
	}
}

// TestTraceKeepsOutCredentialsAndMessages covers sessions that carry secrets
// and messages: an accepted AUTH with its credentials on lines after a 334,
// and a message in DATA and in BDAT. Trace gets the commands, the prompts and
// the replies, and none of the credentials and none of the message.
func TestTraceKeepsOutCredentialsAndMessages(t *testing.T) {
	t.Parallel()

	user := base64.StdEncoding.EncodeToString([]byte("joe"))
	pass := base64.StdEncoding.EncodeToString([]byte("secret"))
	plain := base64.StdEncoding.EncodeToString([]byte("\x00joe\x00secret"))
	body := "Subject: private\r\n\r\nthe text of the message\r\n"

	secrets := []string{user, pass, plain, "secret", "private", "the text of the message"}

	tests := []struct {
		name string
		// session drives the client after EHLO and before QUIT.
		session      func(c *rawClient)
		wantCommands []string
		// wantReplies are lines that the trace must hold.
		wantReplies []string
	}{
		{
			name: "AUTH PLAIN after a 334",
			session: func(c *rawClient) {
				c.send("AUTH PLAIN")
				c.send("%s", plain)
			},
			wantCommands: []string{"EHLO client.example.org", "AUTH PLAIN", "QUIT"},
			wantReplies:  []string{"235 2.7.0 OK, you are now authenticated"},
		},
		{
			name: "AUTH LOGIN after a 334",
			session: func(c *rawClient) {
				c.send("AUTH LOGIN")
				c.send("%s", user)
				c.send("%s", pass)
			},
			wantCommands: []string{"EHLO client.example.org", "AUTH LOGIN", "QUIT"},
			wantReplies:  []string{"334 VXNlcm5hbWU6", "334 UGFzc3dvcmQ6", "235 2.7.0 OK, you are now authenticated"},
		},
		{
			name: "DATA",
			session: func(c *rawClient) {
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				c.send("%s.", body)
			},
			wantCommands: []string{
				"EHLO client.example.org",
				"MAIL FROM:<sender@example.org>",
				"RCPT TO:<recipient@example.net>",
				"DATA",
				"QUIT",
			},
			wantReplies: []string{"250 2.0.0 Thank you."},
		},
		{
			name: "BDAT",
			session: func(c *rawClient) {
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.write([]byte(fmt.Sprintf("BDAT %d LAST\r\n%s", len(body), body)))
				c.line()
			},
			wantCommands: []string{
				"EHLO client.example.org",
				"MAIL FROM:<sender@example.org>",
				"RCPT TO:<recipient@example.net>",
				fmt.Sprintf("BDAT %d LAST", len(body)),
				"QUIT",
			},
			wantReplies: []string{fmt.Sprintf("250 2.0.0 Message OK, %d octets received", len(body))},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &traceRecorder{}
			ts := runserver(t, &smtpd.Server{
				Hostname:          "mx.example.org",
				AllowInsecureAuth: true,
				Logger:            testLogger(t),
			}, acceptAuth(), rec.middleware())

			c := dialRaw(t, ts.Addr)
			c.send("EHLO client.example.org")
			tc.session(c)
			c.send("QUIT")
			waitSessionEnd(t, ts)

			var commands []string
			replies := map[string]bool{}
			for _, l := range rec.all() {
				if l.FromClient {
					commands = append(commands, l.Text)
				} else {
					replies[l.Text] = true
				}
				for _, secret := range secrets {
					if strings.Contains(l.Text, secret) {
						t.Errorf("trace line %q holds %q", l.Text, secret)
					}
				}
			}

			if !reflect.DeepEqual(commands, tc.wantCommands) {
				t.Errorf("commands: got %q, want %q", commands, tc.wantCommands)
			}
			for _, want := range tc.wantReplies {
				if !replies[want] {
					t.Errorf("the trace has no reply %q", want)
				}
			}
		})
	}
}

// TestTracePanicIsContained covers a Trace hook that panics on every line.
// The session goes on, and the hook after it still gets every line.
func TestTracePanicIsContained(t *testing.T) {
	t.Parallel()

	rec := &traceRecorder{}
	panicky := smtpd.Middleware{
		Trace: func(context.Context, smtpd.Peer, smtpd.TraceLine) { panic("a broken Trace hook") },
	}
	ts := runserver(t, &smtpd.Server{Hostname: "mx.example.org", Logger: testLogger(t)}, panicky, rec.middleware())

	c := dialRaw(t, ts.Addr)
	if reply := c.send("HELO client.example.org"); reply != "250 Go ahead" {
		t.Errorf("HELO reply = %q, want %q", reply, "250 Go ahead")
	}
	if reply := c.send("QUIT"); reply != "221 OK, bye" {
		t.Errorf("QUIT reply = %q, want %q", reply, "221 OK, bye")
	}
	waitSessionEnd(t, ts)

	if got := len(rec.all()); got != 5 {
		t.Errorf("the second hook got %d lines, want 5: the greeting, 2 commands and 2 replies", got)
	}
}
