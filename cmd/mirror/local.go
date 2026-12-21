// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/server"
)

// versionText is the version the local socket compares: a command of another binary is refused.
func versionText() string { return version + " (" + commit + ")" }

// openLocal opens the local socket for the commands, after the database and before the ports
// (docs/concepts/11-host-operation.md, Checks at the start). A failed check stops the start. extra adds calls for
// tests.
func (n *node) openLocal(extra map[string]hostapi.Call) error {
	dir, _ := n.settings().Host.Folder()
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("host.socket_dir: %w", err)
	}
	calls := hostapi.TokenCalls(n.tokenOps())
	calls[hostcall.CallStatus] = hostapi.StatusCall(n.status)
	calls[hostcall.CallConfigReload] = hostapi.ReloadCall(n)
	calls[hostcall.CallUpdateCheck] = hostapi.UpdateCheckCall(n.updateCheckCall)
	maps.Copy(calls, hostapi.HostCalls(n.hostOps()))
	maps.Copy(calls, extra)
	h := &hostapi.Handler{Version: versionText(), Log: n.log, Calls: calls}
	n.local, err = server.OpenLocal(server.LocalConfig{Dir: abs, Group: n.settings().Host.Group,
		Handler: localHandler{h}, CheckFolder: hostcall.CheckServerFolder, Answering: hostcall.Answering, Log: n.log,
		Stopped: n.localStopped})
	if err != nil {
		return err
	}
	n.localOpened()
	n.log.Info("local socket listens", "path", n.local.Path())
	return nil
}

// status is the state of the node for `mirror status`.
func (n *node) status(context.Context) (hostcall.Status, error) {
	host, err := os.Hostname()
	if err != nil {
		n.log.Warn("cannot read the host name", "error", err)
	}
	return hostcall.Status{Node: host, NodeID: n.nodeID, Serving: n.core.Ready(), Version: versionText(),
		Started: n.started}, nil
}

// localHandler passes the connections of the local socket to hostapi, with the account of the caller.
type localHandler struct{ h *hostapi.Handler }

func (l localHandler) ServeLocal(ctx context.Context, c server.LocalConn) {
	l.h.ServeLocal(ctx, localConn{c})
}
func (l localHandler) Busy(c server.LocalConn) { l.h.Busy(localConn{c}) }

type localConn struct{ server.LocalConn }

func (c localConn) Caller() (hostcall.Caller, error) {
	p, err := c.LocalConn.Caller()
	if err != nil {
		return hostcall.Caller{}, err
	}
	return hostcall.Caller{Name: p.Name, ID: p.ID, IDKind: p.IDKind, PID: p.PID}, nil
}
