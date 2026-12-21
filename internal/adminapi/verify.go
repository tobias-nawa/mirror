// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package adminapi

import (
	"context"
	"net/http"

	"github.com/tobias-nawa/mirror/internal/apihttp"
	"github.com/tobias-nawa/mirror/internal/service/admin"
)

// verifyAuditChain starts a chain check: 202 with Location and the check as it is now.
func (a *api) verifyAuditChain(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.VerifyAudit(ctx, c.who, func(req *admin.AuditVerifyRequest) error {
		var b verifyBody
		if err := apihttp.ReadJSON(c.r, &b); err != nil {
			return err
		}
		*req = b.request()
		return nil
	})
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusAccepted, Body: verificationOf(v),
		Location: admin.AuditVerificationPath(v.ID)}, nil
}

func (a *api) getAuditVerification(ctx context.Context, c call) (apihttp.Answer, error) {
	v, err := a.core.AuditVerification(ctx, c.who, c.r.PathValue("id"))
	if err != nil {
		return apihttp.Answer{}, err
	}
	return apihttp.Answer{Status: http.StatusOK, Body: verificationOf(v)}, nil
}

// verifyBody is the schema AuditVerifyRequest.
type verifyBody struct {
	Since string     `json:"since"`
	Until string     `json:"until"`
	Heads []headBody `json:"heads"`
}

// headBody is the schema AuditHead.
type headBody struct {
	Record string `json:"record"`
	Node   string `json:"node"`
	Seq    int64  `json:"seq"`
	SHA256 string `json:"sha256"`
}

func (b verifyBody) request() admin.AuditVerifyRequest {
	out := admin.AuditVerifyRequest{Since: b.Since, Until: b.Until}
	for _, h := range b.Heads {
		out.Heads = append(out.Heads, admin.AuditHeadText{Record: h.Record, Node: h.Node, Seq: h.Seq, SHA256: h.SHA256})
	}
	return out
}

// verificationDTO is the schema AuditVerification.
type verificationDTO struct {
	ID         string     `json:"id"`
	Node       string     `json:"node"`
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	StartedAt  string     `json:"started_at"`
	StartedBy  string     `json:"started_by"`
	FinishedAt string     `json:"finished_at,omitempty"`
	Checked    int64      `json:"checked"`
	Report     *reportDTO `json:"report,omitempty"`
}

// reportDTO is the schema AuditVerifyReport.
type reportDTO struct {
	Whole   bool      `json:"whole"`
	Checked int64     `json:"checked"`
	First   string    `json:"first,omitempty"`
	Last    string    `json:"last,omitempty"`
	Break   *breakDTO `json:"break,omitempty"`
}

// breakDTO is the schema AuditBreak.
type breakDTO struct {
	Node    string `json:"node"`
	Seq     int64  `json:"seq"`
	Time    string `json:"time"`
	Missing bool   `json:"missing"`
	Problem string `json:"problem"`
}

func verificationOf(v admin.AuditVerification) verificationDTO {
	d := verificationDTO{ID: v.ID, Node: v.Node, State: v.State, Reason: v.Reason,
		StartedAt: apihttp.TimeText(v.StartedAt),
		StartedBy: v.StartedBy, FinishedAt: apihttp.TimeText(v.FinishedAt), Checked: v.Checked}
	if r := v.Report; r != nil {
		d.Report = &reportDTO{Whole: r.Break == nil, Checked: r.Checked, First: apihttp.TimeText(r.First),
			Last: apihttp.TimeText(r.Last)}
		if b := r.Break; b != nil {
			d.Report.Break = &breakDTO{Node: b.Node, Seq: b.Seq, Time: apihttp.TimeText(b.Time), Missing: b.ID == 0,
				Problem: b.Problem}
		}
	}
	return d
}
