// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"testing"
)

// TestMirrorsNeedACaller: each mirror operation reaches the check of the caller, which refuses a call without a
// token.
func TestMirrorsNeedACaller(t *testing.T) {
	t.Parallel()
	o := New(freshAPI(t, nil))
	ctx := context.Background()
	_, err1 := o.ListMirrors(ctx, Caller{}, Query{})
	_, err2 := o.GetMirror(ctx, Caller{}, "npm-main")
	_, err3 := o.ClientSetup(ctx, Caller{}, "npm-main")
	for i, err := range []error{err1, err2, err3} {
		if err == nil {
			t.Errorf("operation %d answered a call without a caller", i+1)
		}
	}
}
