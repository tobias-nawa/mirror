// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"slices"
)

// LanguagePath is the route of the language menu on both web UIs (docs/concepts/13-languages.md, "A user's
// choice").
const LanguagePath = "/account/language"

// LanguageBrowser is the choice that lets the header Accept-Language decide.
const LanguageBrowser = "browser"

// maxLanguageForm bounds the body of the language form: a tag and a path of at most 512 bytes, each encoded as up
// to 3 bytes per byte in a form, fit with room to spare.
const maxLanguageForm = 4 << 10

// Notice is the content of the page that says why a form of the menu changed nothing, with the way back.
type Notice struct {
	Message Message
	Back    string
}

// language is the handler of POST /account/language. The session check runs before it. A known choice is stored
// and the browser goes back to the page of the form with 303 See Other; back is a local path, else "/". An unknown
// choice gets 400 and a failed write 503, each with a page that says so; nothing is written.
func (s *Site) language() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxLanguageForm)
		if err := r.ParseForm(); err != nil {
			Plain(w, http.StatusBadRequest, "the form cannot be read")
			return
		}
		back, ok := s.o.LocalPath(r.PostForm.Get("back"))
		if !ok {
			back = "/"
		}
		choice := r.PostForm.Get("language")
		if !s.knownChoice(choice) {
			s.render(w, r, Page{Name: "notice", Status: http.StatusBadRequest, Path: back,
				Data: Notice{Message: Message{Key: "common.language-unknown"}, Back: back}})
			return
		}
		if err := s.o.SetLanguage(r, choice); err != nil {
			// The core logs the cause. The transaction holds the audit log entry, so a write that failed is one
			// whose entry could not be written.
			s.render(w, r, Page{Name: "notice", Status: http.StatusServiceUnavailable, Path: back,
				Data: Notice{Message: Message{Key: "common.not-saved", Args: []string{"code", "audit-unavailable"}},
					Back: back}})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, back, http.StatusSeeOther)
	})
}

// knownChoice reports whether choice is "browser" or the tag of a language of the site.
func (s *Site) knownChoice(choice string) bool {
	return choice == LanguageBrowser || slices.ContainsFunc(s.languages, func(l Language) bool {
		return l.Tag == choice
	})
}
