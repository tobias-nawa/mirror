// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"testing"
)

// TestMirrorsNeedACaller: each mirror operation reaches the check of the caller, which refuses a call without a
// token, before it reads the body.
func TestMirrorsNeedACaller(t *testing.T) {
	t.Parallel()
	o := New(freshAPI(t, nil))
	ctx := addr()
	read := false
	_, err1 := o.MirrorConfig(ctx, Caller{}, "npm-main")
	_, err2 := o.CreateMirror(ctx, Caller{}, func(*MirrorCreate) error { read = true; return nil })
	_, err3 := o.UpdateMirror(ctx, Caller{}, "npm-main", nil, func(*MirrorPatch) error { read = true; return nil })
	err4 := o.DeleteMirror(ctx, Caller{}, "npm-main", nil)
	for i, err := range []error{err1, err2, err3, err4} {
		if err == nil {
			t.Errorf("operation %d answered a call without a caller", i+1)
		}
	}
	if read {
		t.Error("a body was read before the check of the caller")
	}
	k, err := MirrorKeysOf(struct {
		Upstream string `json:"upstream"`
	}{"https://a.example/"})
	if err != nil || k["upstream"] != "https://a.example/" || MirrorConfigPath("m") != "/api/v1/mirrors/m/config" {
		t.Errorf("keys %v %v", k, err)
	}
}
