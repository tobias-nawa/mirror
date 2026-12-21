// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// The dashboard with its active alerts, and the form that acknowledges alerts of an event (docs/screens/dashboard.md,
// decision 0051). Only a person acknowledges; the core refuses a token and every role but security admin and admin.

// ackPath is the path of the form that acknowledges alerts.
const ackPath = "/alerts/acknowledge"

// maxAck is the most alerts one acknowledgment covers (alerts.MaxAcknowledge).
const maxAck = 100

// refusedKeys are the lines of an alert that the core did not acknowledge, by the code of its outcome.
var refusedKeys = map[string]string{
	"not-found":  "dashboard.ack.refused-not-found",
	"ended":      "dashboard.ack.refused-ended",
	"measured":   "dashboard.ack.refused-measured",
	"own-action": "dashboard.ack.refused-own",
	"refused":    "dashboard.ack.refused",
}

// Alert is an active alert as the dashboard shows it.
type Alert struct {
	ID, Kind, Object string
	Critical         bool
	NeedsAck         bool
	Raised           time.Time
	// Checked marks an alert that the form of the acknowledgment selects.
	Checked bool
}

// alertsPage is the content of the dashboard: the version and the active alerts, or why the alerts cannot be read.
type alertsPage struct {
	Version     string
	Alerts      []Alert
	Unavailable []web.Message
}

// ackForm is the content of the form that acknowledges alerts.
type ackForm struct {
	Alerts  []Alert
	Note    string
	Refused []web.Message
}

func (p pages) dashboard(w http.ResponseWriter, r *http.Request) {
	page := alertsPage{Version: p.version}
	status := 0
	alerts, err := p.activeAlerts(r)
	if err != nil {
		var detail string
		status, detail = user.Refusal(err)
		page.Unavailable = []web.Message{{Key: "dashboard.status-unavailable", Args: []string{"reason", detail}}}
	}
	page.Alerts = alerts
	p.site.Render(w, r, "alerts", status, page)
}

func (p pages) alerts(mux *http.ServeMux) {
	p.handle(mux, "GET "+ackPath, p.ackForm)
	p.handle(mux, "POST "+ackPath, p.acknowledge)
}

// activeAlerts returns the active alerts, the newest first.
func (p pages) activeAlerts(r *http.Request) ([]Alert, error) {
	who, err := p.caller(r)
	if err != nil {
		return nil, err
	}
	page, err := p.ops.ListAlerts(r.Context(), who, mustQuery(admin.AlertListParams, "state", "active",
		"limit", "100"))
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(page.Items))
	for _, a := range page.Items {
		out = append(out, Alert{ID: a.ID, Kind: a.Kind, Object: object(a.Subject), Critical: a.Severity == "critical",
			NeedsAck: a.NeedsAck, Raised: a.RaisedAt})
	}
	return out, nil
}

// object names what an alert is about: the fields of its subject that name a thing, in a fixed order.
func object(s admin.AlertSubject) string {
	var parts []string
	for _, f := range []string{s.Mirror, s.Package, s.Version, s.Port, s.Certificate, s.Setting, s.Token, s.Node} {
		if f != "" {
			parts = append(parts, f)
		}
	}
	return strings.Join(parts, " ")
}

// ackable returns the active alerts that need an acknowledgment, those of ids checked.
func (p pages) ackable(r *http.Request, ids []string) ([]Alert, error) {
	all, err := p.activeAlerts(r)
	var out []Alert
	for _, a := range all {
		if a.NeedsAck {
			a.Checked = slices.Contains(ids, a.ID)
			out = append(out, a)
		}
	}
	return out, err
}

func (p pages) ackForm(w http.ResponseWriter, r *http.Request) {
	alerts, err := p.ackable(r, r.URL.Query()["id"])
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	p.site.Render(w, r, "alert-ack", 0, ackForm{Alerts: alerts})
}

func (p pages) acknowledge(w http.ResponseWriter, r *http.Request) {
	if !readForm(w, r) {
		return
	}
	ids, note := r.PostForm["id"], strings.TrimSpace(r.PostForm.Get("note"))
	who, err := p.caller(r)
	var alerts []Alert
	if err == nil {
		alerts, err = p.ackable(r, ids)
	}
	if err != nil {
		p.refused(w, r, "common.cannot-read", "/", err)
		return
	}
	form := ackForm{Alerts: alerts, Note: note}
	if len(ids) == 0 || len(ids) > maxAck {
		form.Refused = []web.Message{{Key: "dashboard.ack.choose"}}
		p.site.Render(w, r, "alert-ack", http.StatusBadRequest, form)
		return
	}
	out, err := p.acc.AcknowledgeAlerts(r.Context(), who, ids, note)
	if err != nil {
		status, detail := user.Refusal(err)
		form.Refused = []web.Message{{Key: "dashboard.ack.not-acknowledged", Args: []string{"reason", detail}}}
		if status == http.StatusBadRequest {
			form.Refused = []web.Message{{Key: "dashboard.ack.note-required"}}
		}
		p.site.Render(w, r, "alert-ack", status, form)
		return
	}
	kinds := map[string]string{}
	for _, a := range alerts {
		kinds[a.ID] = a.Kind
	}
	for _, o := range out {
		if o.Refused != "" {
			kind, key := kinds[o.ID], refusedKeys[o.Refused]
			if kind == "" {
				kind = o.ID
			}
			if key == "" {
				key = refusedKeys["refused"]
			}
			form.Refused = append(form.Refused, web.Message{Key: key, Args: []string{"kind", kind}})
		}
	}
	if len(form.Refused) == 0 {
		web.SeeOther(w, "/")
		return
	}
	// The others were acknowledged; the form shows the alerts that are still active.
	form.Alerts, _ = p.ackable(r, nil)
	p.site.Render(w, r, "alert-ack", http.StatusConflict, form)
}
