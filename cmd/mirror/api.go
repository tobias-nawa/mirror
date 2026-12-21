// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/adminapi"
	"github.com/tobias-nawa/mirror/internal/adminweb"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/auth/oidc"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/i18n"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/userapi"
	"github.com/tobias-nawa/mirror/internal/userweb"
	"github.com/tobias-nawa/mirror/internal/web"
)

// openAPI builds the API part of the core and the handlers of the user port and the admin port.
func (n *node) openAPI(log *audit.Log) error {
	var caPEM []byte
	if n.ca != nil {
		caPEM = n.ca.CertificatePEM()
	}
	api, err := service.NewAPI(service.APIOptions{Store: n.st, Accounts: n.accounts, Audit: log,
		Settings: n.settings(), Ready: n.core.Ready, NodeID: n.nodeID, Version: version, CACertificate: caPEM,
		Alerts: n.alerts, Decider: n.core, Logger: n.log})
	if err != nil {
		return err
	}
	n.api = api
	s := n.settings()
	n.userAPI, n.adminAPI = userAPI(api, n.log), adminAPI(api, n.log)
	if err := n.openText(); err != nil {
		return err
	}
	userUI, adminUI, err := n.webUIs(s)
	if err != nil {
		return err
	}
	n.user = newSwapHandler(portHandler(s.User.API, n.userAPI, userUI))
	n.admin = newSwapHandler(portHandler(s.Admin.API, n.adminAPI, adminUI))
	return nil
}

// userAPI is the router of /api/ on the user port: the user API.
func userAPI(api *service.API, log *slog.Logger) http.Handler {
	ops := user.New(api)
	return userapi.Handler(userapi.Routes(ops, userapi.Options{Port: user.UserPort, Logger: log}), log)
}

// adminAPI is the router of /api/ on the admin port: the user API and the admin API, so that a script needs one
// address for everything its scopes allow (docs/concepts/08-api.md, "Ports and paths").
func adminAPI(api *service.API, log *slog.Logger) http.Handler {
	routes := adminapi.Routes(admin.New(api), adminapi.Options{Logger: log})
	routes = append(routes, userapi.Routes(user.New(api), userapi.Options{Port: user.AdminPort, Logger: log})...)
	return adminapi.Handler(routes, log)
}

// portHandler is the handler of the user port or the admin port: /api/ goes to the API when the API of the port is
// on, and every other path to the web UI when web_ui is on. A part that is off answers 404 for each of its paths. The
// web UI runs behind the protection against requests from another origin of docs/concepts/05-roles-and-auth.md,
// "Sessions"; with web_ui off, a state-changing cross-origin request is refused all the same. The security headers
// of internal/web wrap the protection, so its refusal carries them too.
func portHandler(apiOn bool, api, ui http.Handler) http.Handler {
	page := http.NewCrossOriginProtection().Handler(http.NotFoundHandler())
	if ui != nil {
		page = web.Secure(service.Protect(ui, nil))
	}
	return withClientAddress(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The API has its own cross-origin check, which answers with problem details.
		if apiOn && strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		page.ServeHTTP(w, r)
	}))
}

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
	login, err := oidcLogin(s)
	if err != nil {
		return nil, nil, err
	}
	if s.User.WebUI {
		sessions, err := n.sessions(auth.UserPort, s.User, login)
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
		sessions, err := n.sessions(auth.AdminPort, s.Admin, login)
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

// sessions returns the login, the logout, and the session check of one port. The port offers the OIDC login when
// login is set and the port has a public address: the callback address is built from it, never from a request.
func (n *node) sessions(p auth.Port, w config.WebListener, login *auth.OIDC) (*service.Web, error) {
	opt := service.WebOptions{Port: p, PlainHTTP: w.TLS == config.TLSOff, API: n.api, Logger: n.log}
	// A nil *auth.OIDC must not become an interface value that is not nil.
	if login != nil && w.PublicURL != "" {
		opt.OIDC, opt.Callback = login, strings.TrimSuffix(w.PublicURL, "/")+service.OIDCCallbackPath
	}
	return service.NewWeb(n.accounts, opt)
}

// oidcLogin builds the OIDC login of [oidc], or nil while oidc.issuer is empty. It sends no request: the provider is
// discovered at the first login. A client secret or a CA file that cannot be read stops the start or the reload.
func oidcLogin(s *config.Settings) (*auth.OIDC, error) {
	o := s.OIDC
	if o.Issuer == "" {
		return nil, nil
	}
	set := auth.OIDCSettings{Issuer: o.Issuer, ClientID: o.ClientID, Scopes: o.Scopes, RoleClaim: o.RoleClaim,
		RoleMap: map[string]auth.Role{}, PrivateHost: o.PrivateHost}
	for group, role := range o.RoleMap {
		set.RoleMap[group] = auth.Role(role)
	}
	if o.ClientSecret.IsSet() {
		secret, err := config.ReadSecret(o.ClientSecret)
		if err != nil {
			return nil, fmt.Errorf("oidc.client_secret: %w", err)
		}
		set.ClientSecret = oidc.NewSecret(secret)
	}
	if o.CAFile != "" {
		pem, err := readLimited(o.CAFile, config.MaxCertFile, false)
		if err != nil {
			return nil, fmt.Errorf("oidc.ca_file: %w", err)
		}
		set.RootCAs = x509.NewCertPool()
		if !set.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("oidc.ca_file holds no certificate in PEM")
		}
	}
	login, err := auth.NewOIDC(set, time.Now)
	if err != nil {
		return nil, fmt.Errorf("[oidc]: %w", err)
	}
	return login, nil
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
