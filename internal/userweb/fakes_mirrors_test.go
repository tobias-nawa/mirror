// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package userweb

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service/user"
)

// fakeMirrors are the read operations of the mirror pages with the answers of a test. A nil function panics.
type fakeMirrors struct {
	list  func(q user.Query) (user.MirrorPage, error)
	get   func(name string) (user.MirrorView, error)
	setup func(name string) (user.ClientSetup, error)
	ca    func() ([]byte, error)
}

func (f *fakeMirrors) ListMirrors(_ context.Context, _ user.Caller, q user.Query) (user.MirrorPage, error) {
	return f.list(q)
}

func (f *fakeMirrors) GetMirror(_ context.Context, _ user.Caller, name string) (user.MirrorView, error) {
	return f.get(name)
}

func (f *fakeMirrors) ClientSetup(_ context.Context, _ user.Caller, name string) (user.ClientSetup, error) {
	return f.setup(name)
}

func (f *fakeMirrors) CACertificate(context.Context) ([]byte, error) { return f.ca() }
