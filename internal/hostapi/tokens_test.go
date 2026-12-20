// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// value is a token value as the fake operations return it, built at run time.
var value = "mirror_pull_" + strings.Repeat("0a", 8) + "_" + strings.Repeat("5e", 32)

// fakeTokens records the arguments and the caller of each operation.
type fakeTokens struct {
	caller hostcall.Caller
	args   hostcall.TokenCreateArgs
	id     string
	err    *hostcall.Error
}

func (f *fakeTokens) CreateToken(_ context.Context, by hostcall.Caller,
	args hostcall.TokenCreateArgs) (hostcall.TokenCreated, *hostcall.Error) {
	f.caller, f.args = by, args
	return hostcall.TokenCreated{ID: "0a0a0a0a0a0a0a0a", Name: args.Name, Token: value}, f.err
}

func (f *fakeTokens) ListTokens(_ context.Context, by hostcall.Caller) ([]hostcall.TokenInfo, *hostcall.Error) {
	f.caller = by
	return []hostcall.TokenInfo{{ID: "1"}, {ID: "2"}, {ID: "3"}}, f.err
}

func (f *fakeTokens) RotateToken(_ context.Context, by hostcall.Caller, id string) (hostcall.TokenCreated,
	*hostcall.Error) {
	f.caller, f.id = by, id
	return hostcall.TokenCreated{ID: "0b", Token: value}, f.err
}

func (f *fakeTokens) RevokeToken(_ context.Context, by hostcall.Caller, id string) (hostcall.TokenRevoked,
	*hostcall.Error) {
	f.caller, f.id = by, id
	return hostcall.TokenRevoked{ID: id}, f.err
}

func TestTokenCalls(t *testing.T) {
	refused := &hostcall.Error{Code: hostcall.CodeInvalid, Message: "token x: unknown kind"}
	for _, c := range []struct {
		name, call, args string
		err              *hostcall.Error
		items            int
		code             string
		id               string
	}{
		{"create", hostcall.CallTokenCreate, `{"kind":"pull","name":"ci","mirrors":["npm"],"expires":"30d"}`, nil,
			1, "", ""},
		{"create refused", hostcall.CallTokenCreate, `{"kind":"x","name":"ci"}`, refused, 0, hostcall.CodeInvalid,
			""},
		{"create with an unknown field", hostcall.CallTokenCreate, `{"kind":"pull","name":"ci","owner":"bob"}`, nil,
			0, hostcall.CodeBadRequest, ""},
		{"list", hostcall.CallTokenList, ``, nil, 3, "", ""},
		{"list refused", hostcall.CallTokenList, ``, refused, 0, hostcall.CodeInvalid, ""},
		{"list with arguments", hostcall.CallTokenList, `{"all":true}`, nil, 0, hostcall.CodeBadRequest, ""},
		{"rotate", hostcall.CallTokenRotate, `{"id":"0a0a0a0a0a0a0a0a"}`, nil, 1, "", "0a0a0a0a0a0a0a0a"},
		{"rotate with a number", hostcall.CallTokenRotate, `{"id":7}`, nil, 0, hostcall.CodeBadRequest, ""},
		{"revoke", hostcall.CallTokenRevoke, `{"id":"0c0c0c0c0c0c0c0c"}`, nil, 1, "", "0c0c0c0c0c0c0c0c"},
		{"revoke unconfirmed", hostcall.CallTokenRevoke, `{"id":"0c0c0c0c0c0c0c0c"}`, nil, 0,
			hostcall.CodeBadRequest, ""},
		{"revoke refused", hostcall.CallTokenRevoke, `{"id":"0c"}`, refused, 0, hostcall.CodeInvalid, ""},
		{"revoke with an unknown field", hostcall.CallTokenRevoke, `{"id":"0c","all":1}`, nil, 0, hostcall.CodeBadRequest, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := &fakeTokens{err: c.err}
			h := &Handler{Version: version, Calls: TokenCalls(ops)}
			r := hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: c.call,
				Confirmed: !strings.HasSuffix(c.name, "unconfirmed")}
			if c.args != "" {
				r.Args = json.RawMessage(c.args)
			}
			frames, log := exchange(t, h, request(t, r), nil)
			checkEnd(t, frames, c.items, c.code)
			if c.code == "" && (ops.caller != operator || ops.id != c.id) {
				t.Errorf("caller %+v and id %q, want the operator and %q", ops.caller, ops.id, c.id)
			}
			// The log names the call and the result; never an argument or an item, which holds the token.
			if !strings.Contains(log, "call="+c.call) || strings.Contains(log, value) ||
				strings.Contains(log, "npm") || strings.Contains(log, "30d") {
				t.Errorf("log %q", log)
			}
		})
	}
	ops := &fakeTokens{}
	h := &Handler{Version: version, Calls: TokenCalls(ops)}
	frames, _ := exchange(t, h, request(t, hostcall.Request{Protocol: hostcall.Protocol, Version: version,
		Call: hostcall.CallTokenCreate, Args: json.RawMessage(`{"kind":"api","name":"siem","scopes":["audit.read"]}`)}),
		nil)
	var got hostcall.TokenCreated
	if err := hostcall.Strict(frames[0].Item, &got); err != nil || got.Token != value ||
		ops.args.Scopes[0] != "audit.read" {
		t.Errorf("item %s, %v; args %+v", frames[0].Item, err, ops.args)
	}
}

// checkEnd checks that frames are items items and an end frame with the error code, or none.
func checkEnd(t *testing.T, frames []hostcall.Frame, items int, code string) {
	t.Helper()
	if len(frames) != items+1 {
		t.Fatalf("frames %+v", frames)
	}
	end := frames[len(frames)-1]
	if (end.Error == nil) != (code == "") || end.Error != nil && end.Error.Code != code {
		t.Errorf("end frame %+v", end.Error)
	}
}
