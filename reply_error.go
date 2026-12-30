package smtpd

import (
	"fmt"
	"net/textproto"
	"strings"
	"unicode/utf8"
)

// maxReplyMessage bounds the text that ErrorFromReply takes over. RFC 5321
// section 4.5.3.1.5 gives 512 octets for a reply line, and the two codes and
// the line break need some of them.
const maxReplyMessage = 480

// ErrorFromReply gives the reply of another server as an Error, for a relay
// that passes the answer of the next server on to its client. net/smtp gives
// such a reply as a *textproto.Error:
//
//	var reply *textproto.Error
//	if errors.As(err, &reply) {
//	    return ctx, smtpd.ErrorFromReply(reply)
//	}
//
// A status code of RFC 3463 at the start of the text goes to Enhanced. The
// lines of a longer reply become one line, and a text over 480 bytes is cut. A
// reply without a text gets one that says so.
//
// A 421 becomes a 451. It ends the session with the next server, and the
// session of the client goes on. A nil reply, and one that is no 4yz or 5yz, also
// become a 451, with a text of its own.
//
// Pass on only the replies to MAIL, RCPT and DATA. A reply to AUTH is about
// the credentials of the relay, and the client cannot act on it.
func ErrorFromReply(reply *textproto.Error) Error {
	if reply == nil || reply.Code < 400 || reply.Code > 599 {
		return Error{Code: 451, Enhanced: EnhancedCode{4, 3, 0}, Message: "The next server gave an unexpected reply"}
	}

	out := Error{Code: reply.Code}
	if out.Code == 421 {
		out.Code = 451
	}

	var parts []string
	for line := range strings.SplitSeq(reply.Msg, "\n") {
		status, text := cutStatusCode(out.Code, strings.TrimSpace(line))
		if !out.Enhanced.valid() {
			out.Enhanced = status
		}
		if text = strings.TrimSpace(text); text != "" {
			parts = append(parts, text)
		}
	}
	if len(parts) == 0 {
		// RFC 5321 section 4.2 tells a server to send no bare code, and
		// net/smtp reads a code without a space after it as a broken reply.
		parts = append(parts, "The next server gave no reason")
	}
	out.Message = cutText(strings.Join(parts, " "), maxReplyMessage)
	return out
}

// cutStatusCode splits a line of a reply into its status code and the text
// after it. A line without a status code for that reply code gives the zero
// value and the whole line.
func cutStatusCode(code int, line string) (EnhancedCode, string) {
	if !startsWithStatusCode(code, line) {
		return EnhancedCode{}, line
	}

	status, text, _ := strings.Cut(line, " ")
	var out EnhancedCode
	if _, err := fmt.Sscanf(status, "%d.%d.%d", &out[0], &out[1], &out[2]); err != nil {
		return EnhancedCode{}, line
	}
	return out, text
}

// cutText gives at most n bytes of s, and no part of a character.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
