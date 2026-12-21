// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"path/filepath"

	"github.com/tobias-nawa/mirror/internal/adminweb"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/userweb"
	"github.com/tobias-nawa/mirror/internal/web"
)

// openText reads the translated text of the web UIs from the binary. A file that the reader refuses stops the start
// (decision 0028). A lookup error is a mistake in the code: it is logged, and the page shows the key.
func (n *node) openText() error {
	text, err := i18n.LoadEmbedded(func(err error) {
		n.log.Error("a text of the web UI is missing", "error", err.Error())
	})
	if err != nil {
		return err
	}
	n.text = text
	return nil
}

// webUIs builds the web UI of the user port and of the admin port for s. A port with web_ui off gets nil, and then
// no route of its web UI exists (decision 0002).
func (n *node) webUIs(s *config.Settings) (userUI, adminUI http.Handler, err error) {
	if s.User.WebUI {
		sessions, err := n.sessions(auth.UserPort, s.User)
		if err != nil {
			return nil, nil, err
		}
		userUI, err = userweb.Handler(userweb.Options{Sessions: sessions, Text: n.text,
			PlainHTTP: n.plainHTTP("user", s.User.Listener), IdleTimeout: s.Auth.IdleTimeout,
			MaxSessionAge: s.Auth.MaxSessionAge, Logger: n.log})
		if err != nil {
			return nil, nil, err
		}
	}
	if s.Admin.WebUI {
		sessions, err := n.sessions(auth.AdminPort, s.Admin)
		if err != nil {
			return nil, nil, err
		}
		adminUI, err = adminweb.Handler(adminweb.Options{Sessions: sessions, Text: n.text, Version: version,
			UserWebURL: s.User.PublicURL, PlainHTTP: n.plainHTTP("admin", s.Admin.Listener),
			IdleTimeout: s.Auth.IdleTimeout, MaxSessionAge: s.Auth.MaxSessionAge, Logger: n.log})
		if err != nil {
			return nil, nil, err
		}
	}
	return userUI, adminUI, nil
}

// sessions returns the login, the logout, and the session check of one port.
func (n *node) sessions(p auth.Port, w config.WebListener) (*service.Web, error) {
	return service.NewWeb(n.accounts, service.WebOptions{Port: p, PlainHTTP: w.TLS == config.TLSOff, API: n.api,
		Logger: n.log})
}

// plainHTTP returns the danger line of the login page for a port in plain HTTP mode on an address that is not
// loopback (docs/screens/login.md), or nil.
func (n *node) plainHTTP(name string, l config.Listener) *web.PlainHTTP {
	if l.TLS != config.TLSOff {
		return nil
	}
	for _, a := range l.Addresses {
		if !a.IsLoopback() {
			p := &web.PlainHTTP{Key: name + ".tls"}
			if n.path != "" {
				p.File = filepath.Base(n.path)
			}
			return p
		}
	}
	return nil
}
