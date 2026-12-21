// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPortHandler(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for name, c := range map[string]struct {
		on             bool
		method, target string
		crossSite      bool
		want           int
	}{
		"api on":           {true, "GET", "/api/v1/me", false, http.StatusTeapot},
		"api off":          {false, "GET", "/api/v1/me", false, http.StatusNotFound},
		"web":              {true, "GET", "/", false, http.StatusNotFound},
		"web cross-site":   {true, "POST", "/login", true, http.StatusForbidden},
		"api cross-site":   {true, "POST", "/api/v1/me", true, http.StatusTeapot},
		"api not a prefix": {true, "GET", "/apix", false, http.StatusNotFound},
	} {
		r := httptest.NewRequest(c.method, c.target, nil)
		if c.crossSite {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		w := httptest.NewRecorder()
		portHandler(c.on, api, nil).ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", name, w.Code, c.want)
		}
	}
}

func TestOpenAPIRefusesABadRate(t *testing.T) {
	n := openNode(t)
	n.settings().API.RateLimit = 0
	if err := n.openCore(startOptions{}); err == nil || !strings.Contains(err.Error(), "api.rate_limit") {
		t.Errorf("rate 0: %v", err)
	}
}
