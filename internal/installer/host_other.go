// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

//go:build !unix && !windows

package installer

import "errors"

// errSystem is the answer of every change on a system mirror does not install on.
var errSystem = errors.New("mirror install supports Linux, macOS, and Windows")

// MakeDir implements Host.
func (h *OSHost) MakeDir(Step) error { return errSystem }

// WriteFile implements Host.
func (h *OSHost) WriteFile(Step) error { return errSystem }

// CreateKey implements Host.
func (h *OSHost) CreateKey(Step) error { return errSystem }

// CopyBinary implements Host.
func (h *OSHost) CopyBinary(Step) error { return errSystem }

// FindTool implements Host.
func (h *OSHost) FindTool(...string) (string, error) { return "", errSystem }

// CheckExisting implements Host.
func (h *OSHost) CheckExisting(Step) error { return errSystem }

// ServiceConfig implements Host.
func (h *OSHost) ServiceConfig(string) (*ServiceConfig, error) { return nil, errSystem }

// UserInfo implements Host.
func (h *OSHost) UserInfo(string) (UserInfo, error) { return UserInfo{}, errSystem }

// Service implements Host.
func (h *OSHost) Service(Step) error { return errSystem }
