// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// fakeReload records the arguments and the caller, and answers with res and err.
type fakeReload struct {
	caller hostcall.Caller
	args   hostcall.ConfigReloadArgs
	res    Reloaded
	err    *hostcall.Error
}

func (f *fakeReload) ReloadConfig(_ context.Context, by hostcall.Caller,
	args hostcall.ConfigReloadArgs) (Reloaded, *hostcall.Error) {
	f.caller, f.args = by, args
	return f.res, f.err
}

func TestReloadCall(t *testing.T) {
	two := Reloaded{Head: hostcall.ConfigReloadHead{File: "/etc/mirror/mirror.toml"},
		Changes: []hostcall.ConfigChange{{Key: "policy.cooldown", Old: `"3d"`, New: `"7d"`}, {Key: "log.level"}}}
	restart := &hostcall.Error{Code: hostcall.CodeRestartNeeded, Message: "restart"}
	finding := &hostcall.Error{Code: hostcall.CodeInvalid, Message: "m.toml:3:1: unknown key"}
	for _, c := range []struct {
		name, args string
		res        Reloaded
		err        *hostcall.Error
		items      int
		code       string
	}{
		{"reload", `{"file":"/etc/mirror/mirror.toml"}`, two, nil, 3, ""},
		{"check", `{"file":"/etc/mirror/mirror.toml","check":true}`, two, nil, 3, ""},
		{"no change", `{"file":"/etc/mirror/mirror.toml"}`, Reloaded{}, nil, 1, ""},
		{"restart needed", `{"file":"/etc/mirror/mirror.toml"}`, two, restart, 3, hostcall.CodeRestartNeeded},
		{"finding", `{"file":"/etc/mirror/mirror.toml"}`, two, finding, 0, hostcall.CodeInvalid},
		{"unknown field", `{"file":"/x","yes":true}`, two, nil, 0, hostcall.CodeBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := &fakeReload{res: c.res, err: c.err}
			h := &Handler{Version: version, Calls: map[string]Call{hostcall.CallConfigReload: ReloadCall(ops)}}
			frames, _ := exchange(t, h, request(t, hostcall.Request{Protocol: hostcall.Protocol, Version: version,
				Call: hostcall.CallConfigReload, Args: json.RawMessage(c.args)}), nil)
			checkEnd(t, frames, c.items, c.code)
			if c.items == 0 {
				return
			}
			var head hostcall.ConfigReloadHead
			if err := hostcall.Strict(frames[0].Item, &head); err != nil || head.Keys != c.items-1 {
				t.Errorf("head %s, %v", frames[0].Item, err)
			}
			if ops.caller != operator || ops.args.File != "/etc/mirror/mirror.toml" {
				t.Errorf("caller %+v, args %+v", ops.caller, ops.args)
			}
		})
	}
}
