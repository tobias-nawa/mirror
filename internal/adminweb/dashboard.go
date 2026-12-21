// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import "net/http"

func (p pages) dashboard(w http.ResponseWriter, r *http.Request) {
	p.site.Render(w, r, "dashboard", 0, Dashboard{Version: p.version})
}

func (p pages) alerts(*http.ServeMux) {}
