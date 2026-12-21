// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/tobias-nawa/mirror/internal/adminapi"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/userapi"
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
