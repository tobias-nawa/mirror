// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"
	"testing"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// TestUpdateCheckCall checks the arguments, the item, and the exit code of each result of the call update.check.
func TestUpdateCheckCall(t *testing.T) {
	for _, c := range []struct {
		name    string
		args    string
		result  hostcall.UpdateCheck
		err     *hostcall.Error
		wantNow bool
		exit    int
		code    string
	}{
		{"newest", "", hostcall.UpdateCheck{Outcome: "newest"}, nil, false, hostcall.ExitOK, ""},
		{"cooldown", "", hostcall.UpdateCheck{Outcome: "cooldown"}, nil, false, hostcall.ExitOK, ""},
		{"available now", `{"now":true}`, hostcall.UpdateCheck{Outcome: "available"}, nil, true,
			hostcall.ExitAttention, ""},
		{"failed", "", hostcall.UpdateCheck{Outcome: "failed"}, nil, false, hostcall.ExitAttention, ""},
		{"refused", "", hostcall.UpdateCheck{Outcome: "refused"}, nil, false, hostcall.ExitAttention, ""},
		{"freshness", "", hostcall.UpdateCheck{Outcome: "newest", Freshness: "expired"}, nil, false,
			hostcall.ExitAttention, ""},
		{"off", `{"now":true}`, hostcall.UpdateCheck{}, &hostcall.Error{Code: hostcall.CodeInvalid, Message: "off"},
			true, 0, hostcall.CodeInvalid},
		{"unknown argument", `{"later":true}`, hostcall.UpdateCheck{}, nil, false, 0, hostcall.CodeBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			gotNow := false
			h := &Handler{Version: version, Calls: map[string]Call{hostcall.CallUpdateCheck: UpdateCheckCall(
				func(_ context.Context, now bool) (hostcall.UpdateCheck, *hostcall.Error) {
					gotNow = now
					return c.result, c.err
				})}}
			r := hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: hostcall.CallUpdateCheck}
			if c.args != "" {
				r.Args = []byte(c.args)
			}
			frames, _ := exchange(t, h, request(t, r), nil)
			end := frames[len(frames)-1]
			if c.code != "" {
				if end.Error == nil || end.Error.Code != c.code {
					t.Fatalf("end %+v", end)
				}
				return
			}
			if len(frames) != 2 || end.Exit == nil || *end.Exit != c.exit || gotNow != c.wantNow {
				t.Errorf("frames %+v, now %v", frames, gotNow)
			}
		})
	}
}
