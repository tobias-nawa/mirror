// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The audit log pages of docs/screens/audit-log.md. They only read: no role changes or deletes an entry, and
// reading writes no entry.

const (
	auditPath = "/audit-log"
	// auditPage is the number of entries of one page of the screen.
	auditPage = "100"
	// filterTime is the form of From and To: a date and a time of day in UTC, as the rows show it.
	filterTime = "2006-01-02 15:04"
	// verificationsPath is the start of the path of a chain check in the admin API, which the core names in
	// the answer job-running.
	verificationsPath = "/api/v1/audit/verifications/"
)

// auditFilter is the filter form as the person sent it.
type auditFilter struct {
	From, To, Kind, Code, Mirror, Package, Version, User, Token, Address string
}

// auditRow is one entry as a row or the entry page shows it.
type auditRow struct {
	admin.AuditView
	// Who is the actor as the page names it; Details is the JSON object of the changes and notes.
	Who     web.Message
	Details string
}

// auditList is the content of the audit log page.
type auditList struct {
	Filter       auditFilter
	Mirrors      []string
	Rows         []auditRow
	ShowAddress  bool
	Older        string
	Since, Until string
	Refused      []web.Message
}

// chainPage is the content of the page of a chain check.
type chainPage struct {
	V admin.AuditVerification
}

func (p pages) audit(mux *http.ServeMux) {
	p.handle(mux, "GET "+auditPath, p.auditLog)
	p.handle(mux, "GET "+auditPath+"/{node}/{seq}", p.auditEntry)
	p.handle(mux, "POST "+auditPath+"/verify", p.verify)
	p.handle(mux, "GET "+auditPath+"/verify/{id}", p.verification)
}

func (p pages) auditLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := auditFilter{From: q.Get("from"), To: q.Get("to"), Kind: q.Get("kind"), Code: q.Get("code"),
		Mirror: q.Get("mirror"), Package: q.Get("package"), Version: q.Get("version"), User: q.Get("user"),
		Token: q.Get("token"), Address: q.Get("address")}
	out := auditList{Filter: f, Mirrors: p.acc.MirrorNames()}
	who, err := p.caller(r)
	if err != nil {
		p.refused(w, r, "common.cannot-read", auditPath, err)
		return
	}
	pairs, msg := p.auditPairs(r, who, f)
	if msg != nil {
		out.Refused = []web.Message{*msg}
		p.site.Render(w, r, "audit-log", http.StatusBadRequest, out)
		return
	}
	out.Since, out.Until = pairValue(pairs, "since"), pairValue(pairs, "until")
	query, err := query(admin.AuditListParams, append(pairs, "limit", auditPage, "cursor", q.Get("cursor"))...)
	var page admin.AuditPage
	if err == nil {
		page, err = p.ops.ListAudit(r.Context(), who, query)
	}
	if err != nil {
		status, detail := user.Refusal(err)
		out.Refused = []web.Message{{Key: "audit-log.filter-refused", Args: []string{"reason", detail}}}
		p.site.Render(w, r, "audit-log", status, out)
		return
	}
	for _, v := range page.Items {
		out.Rows = append(out.Rows, auditRow{AuditView: v, Who: actorText(v)})
		out.ShowAddress = out.ShowAddress || strings.HasPrefix(v.Kind, "package.")
	}
	out.ShowAddress = out.ShowAddress || f.Address != ""
	if page.Next != "" {
		older := url.Values{}
		for k, v := range q {
			if k != "cursor" && len(v) > 0 && v[0] != "" {
				older.Set(k, v[0])
			}
		}
		older.Set("cursor", page.Next)
		out.Older = auditPath + "?" + older.Encode()
	}
	p.site.Render(w, r, "audit-log", 0, out)
}

// auditPairs turns the filter form into the pairs of the query of listAuditEntries. A time that does not parse, or
// both a user and a token, is a message of the page; the core checks every other value.
func (p pages) auditPairs(r *http.Request, who user.Caller, f auditFilter) ([]string, *web.Message) {
	pairs := []string{"kind", f.Kind, "code", f.Code, "mirror", f.Mirror, "package", f.Package,
		"version", f.Version, "address", f.Address}
	for _, t := range []struct{ name, v string }{{"since", f.From}, {"until", f.To}} {
		if t.v == "" {
			continue
		}
		at, err := time.Parse(filterTime, strings.TrimSpace(t.v))
		if err != nil {
			return nil, &web.Message{Key: "audit-log.time-format"}
		}
		pairs = append(pairs, t.name, at.UTC().Format(time.RFC3339))
	}
	switch {
	case f.User != "" && f.Token != "":
		return nil, &web.Message{Key: "audit-log.user-or-token"}
	case f.Token != "":
		pairs = append(pairs, "actor", "token:"+f.Token)
	case f.User != "":
		id, ok := p.userID(r, who, f.User)
		if !ok {
			return nil, &web.Message{Key: "audit-log.no-user", Args: []string{"name", f.User}}
		}
		pairs = append(pairs, "actor", "user:"+id)
	}
	return pairs, nil
}

// userID returns the id of the user named name; a number is taken as the id. The names need users.read, which a
// security admin lacks: such a person filters by the id.
func (p pages) userID(r *http.Request, who user.Caller, name string) (string, bool) {
	if _, err := strconv.ParseInt(name, 10, 64); err == nil {
		return name, true
	}
	users, err := p.ops.ListUsers(r.Context(), who, mustQuery(admin.UserListParams, "limit", "500"))
	if err != nil {
		return "", false
	}
	for _, u := range users.Items {
		if u.Name == name {
			return strconv.FormatInt(u.ID, 10), true
		}
	}
	return "", false
}

// pairValue returns the value of name in pairs of name and value.
func pairValue(pairs []string, name string) string {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i] == name {
			return pairs[i+1]
		}
	}
	return ""
}

// actorText names the actor of an entry: a user by name, a token by its name and owner, the operator of the host,
// mirror itself, or the client address of a pull without a token.
func actorText(v admin.AuditView) web.Message {
	kind, id, _ := strings.Cut(v.Actor, ":")
	name := v.ActorName
	if name == "" {
		name = id
	}
	switch kind {
	case "user":
		return web.Message{Key: "audit-log.actor-name", Args: []string{"name", name}}
	case "token":
		if v.ActorOwner != "" {
			name += "/" + v.ActorOwner
		}
		return web.Message{Key: "audit-log.actor-token", Args: []string{"name", name}}
	case "local":
		return web.Message{Key: "audit-log.actor-operator", Args: []string{"name", id}}
	case "address":
		return web.Message{Key: "audit-log.actor-name", Args: []string{"name", id}}
	}
	return web.Message{Key: "audit-log.actor-system"}
}

func (p pages) auditEntry(w http.ResponseWriter, r *http.Request) {
	who, err := p.caller(r)
	var v admin.AuditView
	if err == nil {
		v, err = p.ops.AuditEntry(r.Context(), who, r.PathValue("node"), r.PathValue("seq"))
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", auditPath, err)
		return
	}
	p.site.Render(w, r, "audit-entry", 0, auditRow{AuditView: v, Who: actorText(v), Details: string(v.Details)})
}

// verify starts a chain check over the time range of the filter. While a check runs on the node, the page of that
// check opens.
func (p pages) verify(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	who, err := p.caller(r)
	var v admin.AuditVerification
	if err == nil {
		v, err = p.ops.VerifyAudit(r.Context(), who, func(req *admin.AuditVerifyRequest) error {
			req.Since, req.Until = r.PostForm.Get("since"), r.PostForm.Get("until")
			return nil
		})
	}
	if prob := admin.AsProblem(err); err != nil && prob.Code == admin.ProblemJobRunning {
		if id, ok := strings.CutPrefix(prob.Existing, verificationsPath); ok {
			web.SeeOther(w, auditPath+"/verify/"+url.PathEscape(id))
			return
		}
	}
	if err != nil {
		p.refused(w, r, "audit-log.not-checked", auditPath, err)
		return
	}
	web.SeeOther(w, auditPath+"/verify/"+url.PathEscape(v.ID))
}

// verification shows a chain check. While it runs, the chain line asks for the page again every second and takes
// its own line from the answer (htmx: hx-select), so the page needs no script of its own.
func (p pages) verification(w http.ResponseWriter, r *http.Request) {
	who, err := p.caller(r)
	var v admin.AuditVerification
	if err == nil {
		v, err = p.ops.AuditVerification(r.Context(), who, r.PathValue("id"))
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", auditPath, err)
		return
	}
	p.site.Render(w, r, "audit-chain", 0, chainPage{V: v})
}
