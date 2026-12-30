package smtpd_test

import (
	"net/textproto"
	"strings"
	"testing"

	"github.com/chrj/smtpd/v2"
)

func TestErrorFromReply(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code int
		msg  string
		want smtpd.Error
	}{
		{
			name: "a status code in the text",
			code: 550, msg: "5.1.1 No such user",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"},
		},
		{
			name: "no status code",
			code: 452, msg: "Mailbox full",
			want: smtpd.Error{Code: 452, Message: "Mailbox full"},
		},
		{
			name: "a status code on each line",
			code: 550, msg: "5.7.26 The mail is not\n5.7.26 authenticated",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 26}, Message: "The mail is not authenticated"},
		},
		{
			name: "a status code and no text",
			code: 550, msg: "5.7.1",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "The next server gave no reason"},
		},
		{
			name: "no text at all",
			code: 450, msg: "",
			want: smtpd.Error{Code: 450, Message: "The next server gave no reason"},
		},
		{
			name: "a line with a status code alone between two others",
			code: 550, msg: "5.7.26 Not authenticated.\n5.7.26\n5.7.26  To learn more, read the guide.",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 26}, Message: "Not authenticated. To learn more, read the guide."},
		},
		{
			name: "spaces before the status code",
			code: 550, msg: " 5.1.1 No such user\n 5.1.1 Try another",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user Try another"},
		},
		{
			name: "a carriage return after the status code",
			code: 550, msg: "5.7.1\r\nRefused",
			want: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "Refused"},
		},
		{
			name: "a status code of another class",
			code: 550, msg: "4.2.2 Mailbox full",
			want: smtpd.Error{Code: 550, Message: "4.2.2 Mailbox full"},
		},
		{
			name: "text that is no status code",
			code: 550, msg: "5.1 is not a version we take",
			want: smtpd.Error{Code: 550, Message: "5.1 is not a version we take"},
		},
		{
			name: "421 ends the other session alone",
			code: 421, msg: "4.3.2 Shutting down",
			want: smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 2}, Message: "Shutting down"},
		},
		{
			name: "a reply that is no error",
			code: 252, msg: "2.5.0 Cannot verify the user",
			want: smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "The next server gave an unexpected reply"},
		},
		{
			name: "a long text",
			code: 550, msg: strings.Repeat("a", 479) + "\u00e9 and more",
			want: smtpd.Error{Code: 550, Message: strings.Repeat("a", 479)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := smtpd.ErrorFromReply(&textproto.Error{Code: tc.code, Msg: tc.msg}); got != tc.want {
				t.Errorf("ErrorFromReply(%d %q) = %#v, want %#v", tc.code, tc.msg, got, tc.want)
			}
		})
	}
}

func TestErrorFromReplyWithoutAReply(t *testing.T) {
	t.Parallel()

	want := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "The next server gave an unexpected reply"}
	if got := smtpd.ErrorFromReply(nil); got != want {
		t.Errorf("ErrorFromReply(nil) = %#v, want %#v", got, want)
	}
}
