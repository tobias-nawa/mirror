// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import "net/http"

// mirrors registers mirrors-list and client-setup (docs/screens/mirrors-list.md, docs/screens/client-setup.md).
func (p pages) mirrors(mux *http.ServeMux) {}
