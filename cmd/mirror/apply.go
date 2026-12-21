// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/service"
)

var _ service.Applier = (*node)(nil)

// Apply puts a change of the settings or the private namespaces of the database in force without a restart, by the
// steps of a reload (docs/concepts/07-configuration.md, "Which value wins"): under the reload lock it reads the
// stored state, loads the config file of the last start or reload with it, checks the whole, prepares every part,
// and opens the listeners. Then write stores the change with its audit log entry, and only after it committed are
// the new settings in force. A failure before that changes nothing.
func (n *node) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return service.NewProblem(service.ProblemUnavailable, "mirror is starting or stopping; nothing changed, "+
			"try again")
	}
	st, err := stored(ctx)
	if err != nil {
		return err
	}
	old := n.settings()
	next, err := config.LoadStored(n.path, n.file, st)
	if err != nil {
		return err
	}
	r, err := n.prepareReload(ctx, next)
	if err != nil {
		return &service.Refused{Msg: refusedText(err)}
	}
	r.contents, r.opened = n.contents, config.NewlyOpened(old, next)
	if err := r.open(); err != nil {
		return err
	}
	if err := write(old, next); err != nil {
		r.abort()
		return err
	}
	r.commit(ctx)
	return nil
}

// Hold runs fn with the settings in force under the reload lock, so no reload and no Apply changes them meanwhile.
func (n *node) Hold(ctx context.Context, fn func(s *config.Settings) error) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return service.NewProblem(service.ProblemUnavailable, "mirror is starting or stopping; nothing changed, "+
			"try again")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(n.settings())
}

// refusedText is the message of a check of the reload that refuses the new settings. A message that may hold a
// path or a URL of the host is not passed to the client; the log of the node has it.
func refusedText(err error) string {
	msg := err.Error()
	if strings.ContainsAny(msg, `/\`) {
		return "the new settings cannot be put in force on this node; the log of the node has the details"
	}
	return msg
}

// withStored adds the settings and the private namespaces of the database to the config file data of name, unless
// the file sets database.ignore_settings (see config.LoadStored). s are the settings of the file alone, which it
// returns as they are when the database adds nothing.
func (n *node) withStored(ctx context.Context, name string, data []byte, s *config.Settings) (*config.Settings,
	error) {
	if s.Database.IgnoreSettings {
		return s, nil
	}
	st, err := service.StoredState(ctx, n.st.Settings, n.st.Namespaces)
	if err != nil {
		return nil, err
	}
	if len(st.Settings) == 0 && len(st.Namespaces) == 0 {
		return s, nil
	}
	next, err := config.LoadStored(name, data, st)
	if err != nil && !strings.Contains(err.Error(), "ignore_settings") {
		// The file alone passed its checks, so a setting of the database is the cause.
		return nil, fmt.Errorf("%w\n%s", err, storedHint)
	}
	return next, err
}

// storedHint says how to start when a setting of the database breaks a rule of the config reference.
const storedHint = "A setting of the database causes this. Set the key in the config file, which wins over the " +
	"database, or set database.ignore_settings = true in the config file and remove the setting with " +
	"updateSettings (value null)."
