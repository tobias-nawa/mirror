// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package admin

import (
	"bytes"
	"testing"
)

// TestMirrorsNeedACaller: each mirror operation reaches the check of the caller, which refuses a call without a
// token, before it reads the body.
func TestMirrorsNeedACaller(t *testing.T) {
	o := New(freshAPI(t, nil))
	ctx := addr()
	read := false
	_, err1 := o.MirrorConfig(ctx, Caller{}, "npm-main")
	_, err2 := o.CreateMirror(ctx, Caller{}, func(*MirrorCreate) error { read = true; return nil })
	_, err3 := o.UpdateMirror(ctx, Caller{}, "npm-main", nil, func(*MirrorPatch) error { read = true; return nil })
	err4 := o.DeleteMirror(ctx, Caller{}, "npm-main", nil)
	_, err5 := o.ListMirrors(ctx, Caller{}, Query{})
	_, err6 := o.GetMirror(ctx, Caller{}, "npm-main")
	_, err7 := o.ClientSetup(ctx, Caller{}, "npm-main")
	_, err8 := o.UpdateMirrorPolicy(ctx, Caller{}, "npm-main", nil, MirrorPatch{})
	for i, err := range []error{err1, err2, err3, err4, err5, err6, err7, err8} {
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

// TestCACertificateOfTheAdminPort: the admin web UI hands out the same CA certificate as the user API.
func TestCACertificateOfTheAdminPort(t *testing.T) {
	pem := []byte("-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n")
	got, err := New(freshAPI(t, pem)).CACertificate(addr())
	if err != nil || !bytes.Equal(got, pem) || len(MirrorListParams) == 0 {
		t.Errorf("CACertificate = %q, %v", got, err)
	}
}
