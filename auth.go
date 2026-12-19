package smtpd

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
)

func (s *session) handleAUTH(ctx context.Context, cmd *command) context.Context {
	ctx, logger := phasedLoggerFromContext(ctx, "auth")

	// A refusal below that comes before the credentials are read leaves a
	// client that can send them anyway, on lines that the session reads as
	// commands. Those lines reach the log as redacted. PLAIN and LOGIN clear
	// this once they hold their last line of credentials, before they check
	// it.
	s.redactNext = authRefusedLines

	args := cmd.args()
	if len(args) < 1 || len(args) > 2 {
		return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 4}, "Invalid syntax.")
	}

	if !s.server.hasAuthenticator() {
		return s.replyEnhanced(ctx, 502, EnhancedCode{5, 5, 1}, "AUTH not supported.")
	}

	// RFC 4954 section 4 lets one AUTH command succeed in a session, and gives
	// 503 to every one after it. A client that authenticated again could take
	// a second identity on a session whose earlier commands ran under the
	// first one.
	if s.authenticated {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "Already authenticated")
	}

	if s.peer.HeloName == "" {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "Please introduce yourself first.")
	}

	if !s.tls && !s.server.AllowInsecureAuth {
		if s.server.TLSConfig == nil {
			return s.replyEnhanced(ctx, 502, EnhancedCode{5, 5, 1}, "Cannot AUTH in plain text mode and STARTTLS is not available.")
		}
		return s.replyEnhanced(ctx, 530, EnhancedCode{5, 7, 0}, "Cannot AUTH in plain text mode. Use STARTTLS.")
	}

	// RFC 4954 section 4 permits no AUTH command during a mail transaction,
	// and asks for 503. The hooks of a transaction read Peer.Username. An
	// AUTH command between MAIL FROM and RCPT TO gives a sender that was
	// checked without a user, and recipients that are checked with one.
	//
	// A transaction is open from MAIL FROM to the end of the message or to a
	// reset. The chunks of a BDAT transfer stand inside it. The check reads
	// the field of the session and nothing inside the envelope, which the
	// handler of a chunked message can write to.
	//
	// The check stands after the ones above. Each of those says that the
	// session takes no AUTH command as it is, and the end of the transaction
	// changes none of them. A client that reads this refusal first ends its
	// transaction for nothing.
	//
	// The check stands before the mechanism, so the session reads no line of
	// credentials for a command that it refuses.
	if s.envelope != nil {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "Cannot AUTH during a mail transaction. Send AUTH before MAIL FROM.")
	}

	mechanism := strings.ToUpper(args[0])

	username := ""
	password := ""

	switch mechanism {

	case "PLAIN":

		auth := ""

		if len(args) < 2 {
			ctx = s.reply(ctx, 334, "Give me your credentials")
			line, err := s.readLine()
			if err != nil {
				return ctx
			}
			auth = line
		} else {
			auth = args[1]
		}

		// PLAIN carries its credentials on one line, and the session holds
		// it now. Every line that follows is a command again, also after a
		// refusal below.
		s.redactNext = 0

		data, err := base64.StdEncoding.DecodeString(auth)

		if err != nil {
			return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 2}, "Couldn't decode your credentials")
		}

		parts := bytes.Split(data, []byte{0})

		if len(parts) != 3 {
			return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 2}, "Couldn't decode your credentials")
		}

		// RFC 4616 section 2 writes the message as the authorization
		// identity, the user name and the password, and gives the last two
		// one character at the least.
		authzid := string(parts[0])
		username = string(parts[1])
		password = string(parts[2])

		if username == "" || password == "" {
			return s.refuseEmptyCredential(ctx)
		}

		// RFC 4616 section 2 asks the server to verify that the credentials
		// permit the client to act as the authorization identity. The
		// Authenticate hook reads no such identity, so the server cannot ask
		// it, and it takes the one identity that it derives itself: the user
		// name. The check comes before the hook, so that the reply says
		// nothing about the password.
		//
		// The log line names neither identity. They are credentials that a
		// client wrote before it authenticated, and the log keeps no other
		// credential of an AUTH command.
		if authzid != "" && authzid != username {
			logger.WarnContext(ctx, "refused an AUTH PLAIN command that asks to act as another user")
			return s.replyEnhanced(ctx, 535, EnhancedCode{5, 7, 8}, "Leave the authorization identity empty, or make it the user name")
		}

	case "LOGIN":

		encodedUsername := ""

		if len(args) < 2 {
			ctx = s.reply(ctx, 334, "VXNlcm5hbWU6")
			line, err := s.readLine()
			if err != nil {
				return ctx
			}
			encodedUsername = line
		} else {
			encodedUsername = args[1]
		}

		byteUsername, err := base64.StdEncoding.DecodeString(encodedUsername)

		if err != nil {
			return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 2}, "Couldn't decode your credentials")
		}

		if len(byteUsername) == 0 {
			return s.refuseEmptyCredential(ctx)
		}

		ctx = s.reply(ctx, 334, "UGFzc3dvcmQ6")

		encodedPassword, err := s.readLine()
		if err != nil {
			return ctx
		}

		// The password is the last line of credentials of LOGIN. Every line
		// that follows is a command again, also after a refusal below. A
		// refusal of the user name came before it, and keeps the next lines
		// out of the log, because the client can still send the password.
		s.redactNext = 0

		bytePassword, err := base64.StdEncoding.DecodeString(encodedPassword)

		if err != nil {
			return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 2}, "Couldn't decode your credentials")
		}

		if len(bytePassword) == 0 {
			return s.refuseEmptyCredential(ctx)
		}

		username = string(byteUsername)
		password = string(bytePassword)

	default:

		logger.WarnContext(ctx, "unknown authentication mechanism", slog.String("mechanism", mechanism))
		return s.replyEnhanced(ctx, 504, EnhancedCode{5, 5, 4}, "Unknown authentication mechanism")

	}

	var err error
	ctx, err = s.server.authenticate(ctx, s.peer, username, password)
	if err != nil {
		// A drop is not a failed attempt, and it gets no 421 at the limit.
		// The log leaves out the drop, and it keeps a fault joined with it.
		if s.drop(err) {
			logHookError(ctx, err)
			return ctx
		}
		s.authFailures++
		if s.server.tooManyAuthFailures(s.authFailures) {
			// The attempt that reaches the limit takes this reply in the
			// place of the refusal, so that the client reads one answer to
			// its command and learns why the connection ends. The error of
			// the hook reaches no reply, so it goes to the log here.
			logHookError(ctx, err)
			logger.WarnContext(ctx, "closing the session after too many failed authentication attempts",
				slog.Int("attempts", s.authFailures),
			)
			ctx = s.replyEnhanced(ctx, 421, EnhancedCode{4, 7, 0}, "Too many failed authentication attempts")
			return s.close(ctx)
		}
		return s.replyError(ctx, err)
	}

	s.authFailures = 0
	s.authenticated = true
	s.peer.Username = username

	return s.replyEnhanced(ctx, 235, EnhancedCode{2, 7, 0}, "OK, you are now authenticated")

}

// refuseEmptyCredential answers an AUTH exchange with an empty user name or
// an empty password, and the Authenticate hook does not run for it. A hook
// that binds to LDAP with an empty password makes an anonymous bind, and many
// directories answer that with success.
//
// The reply is not a failed attempt, so it leaves the count of
// MaxAuthAttempts as it was. No credential was checked.
func (s *session) refuseEmptyCredential(ctx context.Context) context.Context {
	return s.replyEnhanced(ctx, 501, EnhancedCode{5, 5, 2}, "The user name and the password must not be empty")
}
