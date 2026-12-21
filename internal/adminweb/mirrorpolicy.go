// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminweb

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/service/user"
	"github.com/tobias-nawa/mirror/internal/web"
)

// Edit policy on mirror-detail (docs/screens/mirror-detail.md, "Edit policy"): the policy of the mirror level, sent
// as one merge patch of updateSettings, the one path for the policy keys of every mirror (docs/concepts/08-api.md),
// with the ETag of the settings the form read. A key that the form leaves as it is stays out of the patch, so a form
// that changes nothing writes nothing.

// untilForm is the form of the end of a dry run in the form, in UTC.
const untilForm = "2006-01-02 15:04"

// The choices of the dry run.
const (
	dryOff   = "off"
	dryUntil = "until"
	dryNever = "never"
)

// policyInput is what the form of the policy sends, and what it shows again after a refusal.
type policyInput struct {
	Cooldown, Unit      string
	Dry, Until          string
	NeverReason, Owner  string
	InstallScripts      string
	Reason              string
	HasCooldown, HasNPM bool
}

// policyPage is the content of the form of the policy.
type policyPage struct {
	Name, ETag string
	Rows       []policyRow
	In         policyInput
	Refused    []web.Message
}

// mirrorLevel returns the value of key that the mirror level of the database sets.
func mirrorLevel(c admin.MirrorConfig, key string) (any, bool) {
	v, ok := c.Policy[key]
	if !ok || v.Level != levelMirror || v.Source == sourceDefault || v.Source == sourceFile {
		return nil, false
	}
	return v.Value, true
}

// inputOf fills the form from the keys of c: the cooldown of the mirror level, and the dry run and the install
// scripts in force.
func inputOf(c admin.MirrorConfig) policyInput {
	in := policyInput{Unit: "d", Dry: dryOff, InstallScripts: text(c.Policy["install_scripts"].Value)}
	_, in.HasCooldown = c.Policy["cooldown"]
	_, in.HasNPM = c.Policy["install_scripts"]
	if v, ok := mirrorLevel(c, "cooldown"); ok {
		if d, ok := web.ParseDuration(text(v)); ok && d%(24*time.Hour) != 0 {
			in.Cooldown, in.Unit = strconv.FormatInt(int64(d/time.Hour), 10), "h"
		} else if ok {
			in.Cooldown = strconv.FormatInt(int64(d/(24*time.Hour)), 10)
		}
	}
	if on, _ := c.Policy["dry_run"].Value.(bool); on {
		in.Dry = dryUntil
		until := text(c.Policy["dry_run_until"].Value)
		if until == dryNever {
			in.Dry = dryNever
		} else if t, err := time.Parse(time.RFC3339, until); err == nil {
			in.Until = t.UTC().Format(untilForm)
		}
	}
	return in
}

// readPolicy reads the form of the policy.
func readPolicy(f url.Values, c admin.MirrorConfig) policyInput {
	in := inputOf(c)
	in.Cooldown, in.Unit = strings.TrimSpace(f.Get("cooldown")), f.Get("unit")
	in.Dry, in.Until = f.Get("dry_run"), strings.TrimSpace(f.Get("until"))
	in.NeverReason, in.Owner = strings.TrimSpace(f.Get("never_reason")), strings.TrimSpace(f.Get("owner"))
	if in.HasNPM && f.Has("install_scripts") {
		in.InstallScripts = f.Get("install_scripts")
	}
	in.Reason = strings.TrimSpace(f.Get("reason"))
	return in
}

// patchOf returns the merge patch that turns the policy of c into in, or the message of a value the form refuses.
func patchOf(in policyInput, c admin.MirrorConfig) (admin.MirrorPatch, *web.Message) {
	patch := admin.MirrorPatch{Set: admin.MirrorKeys{}}
	if in.HasCooldown {
		if m := cooldownPatch(&patch, in, c); m != nil {
			return patch, m
		}
		if m := dryPatch(&patch, in, c); m != nil {
			return patch, m
		}
	}
	if in.HasNPM && in.InstallScripts != text(c.Policy["install_scripts"].Value) {
		if in.InstallScripts != "flag" && in.InstallScripts != "block" {
			return patch, &web.Message{Key: "mirror-detail.install-scripts-invalid"}
		}
		patch.Set["policy.install_scripts"] = in.InstallScripts
	}
	if in.Reason != "" && (len(patch.Set) > 0 || len(patch.Null) > 0) {
		patch.Set["policy.reason"] = in.Reason
	}
	return patch, nil
}

// cooldownPatch puts the cooldown of in into patch: empty removes the value of the mirror level.
func cooldownPatch(patch *admin.MirrorPatch, in policyInput, c admin.MirrorConfig) *web.Message {
	cur, set := mirrorLevel(c, "cooldown")
	if in.Cooldown == "" {
		if set {
			patch.Null = append(patch.Null, "policy.cooldown")
		}
		return nil
	}
	n, err := strconv.Atoi(in.Cooldown)
	if err != nil || n < 0 || n > 3650 || (in.Unit != "d" && in.Unit != "h") {
		return &web.Message{Key: "mirror-detail.cooldown-invalid"}
	}
	if want := strconv.Itoa(n) + in.Unit; !set || text(cur) != want {
		patch.Set["policy.cooldown"] = want
	}
	return nil
}

// dryPatch puts the dry run of in into patch. Off sets dry_run to false where a dry run is in force or the mirror
// level sets one; until and never set the end, and never also its reason and owner.
func dryPatch(patch *admin.MirrorPatch, in policyInput, c admin.MirrorConfig) *web.Message {
	on, _ := c.Policy["dry_run"].Value.(bool)
	_, dryHere := mirrorLevel(c, "dry_run")
	untilCur, untilHere := mirrorLevel(c, "dry_run_until")
	var until string
	switch in.Dry {
	case dryOff:
		if on || dryHere {
			patch.Set["policy.dry_run"] = false
		}
		if untilHere {
			patch.Null = append(patch.Null, "policy.dry_run_until", "policy.dry_run_until_reason",
				"policy.dry_run_until_owner")
		}
		return nil
	case dryUntil:
		t, err := time.Parse(untilForm, in.Until)
		if err != nil {
			return &web.Message{Key: "mirror-detail.until-invalid"}
		}
		until = t.UTC().Format(time.RFC3339)
	case dryNever:
		until = dryNever
	default:
		return &web.Message{Key: "mirror-detail.until-invalid"}
	}
	if !on || !dryHere {
		patch.Set["policy.dry_run"] = true
	}
	if !untilHere || text(untilCur) != until {
		patch.Set["policy.dry_run_until"] = until
	}
	if until == dryNever {
		patch.Set["policy.dry_run_until_reason"], patch.Set["policy.dry_run_until_owner"] = in.NeverReason, in.Owner
	} else if text(untilCur) == dryNever {
		patch.Null = append(patch.Null, "policy.dry_run_until_reason", "policy.dry_run_until_owner")
	}
	return nil
}

// settingsPatch returns the body of updateSettings that holds patch, whose keys are those of the mirror name.
func settingsPatch(name string, patch admin.MirrorPatch) func() ([]byte, error) {
	m := make(map[string]any, len(patch.Set)+len(patch.Null))
	for key, v := range patch.Set {
		m["mirrors."+name+"."+key] = v
	}
	for _, key := range patch.Null {
		m["mirrors."+name+"."+key] = nil
	}
	return func() ([]byte, error) { return json.Marshal(m) }
}

// policyOf reads the keys of the mirror of r and the ETag of the settings, which updateSettings checks. ok is false
// when it answered the request.
func (p pages) policyOf(w http.ResponseWriter, r *http.Request) (name string, c admin.MirrorConfig, tag string,
	ok bool) {
	if name, c, ok = p.writable(w, r); !ok {
		return name, c, "", false
	}
	who, err := p.caller(r)
	var v admin.SettingsView
	if err == nil {
		// A query of fixed parts always parses.
		q, _ := query([]string{"prefix"}, "prefix", "mirrors."+name+".policy.")
		v, err = p.ops.ListSettings(r.Context(), who, q)
	}
	if err != nil {
		p.cannotRead(w, r, err)
		return name, c, "", false
	}
	return name, c, v.ETag, true
}

func (p pages) policyForm(w http.ResponseWriter, r *http.Request) {
	if name, c, tag, ok := p.policyOf(w, r); ok {
		p.site.Render(w, r, "mirror-policy", 0, policyPage{Name: name, ETag: tag, Rows: policyRows(c),
			In: inputOf(c)})
	}
}

func (p pages) changePolicy(w http.ResponseWriter, r *http.Request) {
	name, c, tag, ok := p.policyOf(w, r)
	if !ok || !readForm(w, r) {
		return
	}
	in := readPolicy(r.PostForm, c)
	out := policyPage{Name: name, ETag: tag, Rows: policyRows(c), In: in}
	patch, m := patchOf(in, c)
	if m != nil {
		out.Refused = []web.Message{*m}
		p.site.Render(w, r, "mirror-policy", http.StatusBadRequest, out)
		return
	}
	if len(patch.Set) == 0 && len(patch.Null) == 0 {
		web.SeeOther(w, back(name))
		return
	}
	who, err := p.caller(r)
	if err == nil {
		_, err = p.ops.UpdateSettings(r.Context(), who, etag(r.PostForm), settingsPatch(name, patch))
	}
	if err != nil {
		status, detail := user.Refusal(err)
		out.Refused = []web.Message{{Key: "mirror-detail.not-changed", Args: []string{"reason", detail}}}
		p.site.Render(w, r, "mirror-policy", status, out)
		return
	}
	web.SeeOther(w, back(name))
}
