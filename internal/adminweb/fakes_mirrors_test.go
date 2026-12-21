// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
)

// fakeMirrors are the mirror operations of the core with the answers of a test. A nil function panics.
type fakeMirrors struct {
	form   user.MirrorForm
	list   func(q admin.Query) (admin.MirrorPage, error)
	get    func(name string) (admin.MirrorView, error)
	setup  func(name string) (admin.ClientSetup, error)
	ca     func() ([]byte, error)
	config func(name string) (admin.MirrorConfig, error)
	create func(req admin.MirrorCreate, bodyErr error) (admin.MirrorConfig, error)
	update func(name string, ifMatch []string, patch admin.MirrorPatch, bodyErr error) (admin.MirrorConfig, error)
	remove func(name string, ifMatch []string) error
}

func (f *fakeAccount) MirrorForm() user.MirrorForm { return f.mirrors.form }

func (f *fakeOps) ListMirrors(_ context.Context, _ admin.Caller, q admin.Query) (admin.MirrorPage, error) {
	return f.mirrors.list(q)
}

func (f *fakeOps) GetMirror(_ context.Context, _ admin.Caller, name string) (admin.MirrorView, error) {
	return f.mirrors.get(name)
}

func (f *fakeOps) ClientSetup(_ context.Context, _ admin.Caller, name string) (admin.ClientSetup, error) {
	return f.mirrors.setup(name)
}

func (f *fakeOps) CACertificate(context.Context) ([]byte, error) { return f.mirrors.ca() }

func (f *fakeOps) MirrorConfig(_ context.Context, _ admin.Caller, name string) (admin.MirrorConfig, error) {
	return f.mirrors.config(name)
}

func (f *fakeOps) CreateMirror(_ context.Context, _ admin.Caller, body func(*admin.MirrorCreate) error) (
	admin.MirrorConfig, error) {
	var req admin.MirrorCreate
	err := body(&req)
	return f.mirrors.create(req, err)
}

func (f *fakeOps) UpdateMirror(_ context.Context, _ admin.Caller, name string, ifMatch []string,
	body func(*admin.MirrorPatch) error) (admin.MirrorConfig, error) {
	var patch admin.MirrorPatch
	err := body(&patch)
	return f.mirrors.update(name, ifMatch, patch, err)
}

// UpdateMirrorPolicy answers as UpdateMirror, with no error of the body.
func (f *fakeOps) UpdateMirrorPolicy(_ context.Context, _ admin.Caller, name string, ifMatch []string,
	patch admin.MirrorPatch) (admin.MirrorConfig, error) {
	return f.mirrors.update(name, ifMatch, patch, nil)
}

func (f *fakeOps) DeleteMirror(_ context.Context, _ admin.Caller, name string, ifMatch []string) error {
	return f.mirrors.remove(name, ifMatch)
}
