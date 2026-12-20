// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"encoding/json"
	"strings"
	"testing"
)

const testVersion = "0.4.1 (abc)"

func TestDecodeRequest(t *testing.T) {
	ok := `{"protocol":1,"version":"0.4.1 (abc)","call":"status","confirmed":false}`
	for _, c := range []struct {
		name, in, code, msg string
	}{
		{"valid", ok, "", ""},
		{"with args", `{"protocol":1,"version":"0.4.1 (abc)","call":"token.list","args":{"a":1},"confirmed":true}`, "", ""},
		{"other version", `{"protocol":1,"version":"0.4.2 (def)","call":"status","confirmed":false}`,
			CodeVersionMismatch, "mirror 0.4.1 (abc) runs, this command is 0.4.2 (def)."},
		{"other version with a new field", `{"protocol":1,"version":"0.5.0 (x)","call":"status","new":true}`,
			CodeVersionMismatch, ""},
		{"other protocol", `{"protocol":2,"version":"0.4.1 (abc)","call":"status"}`, CodeVersionMismatch, ""},
		{"no version", `{"protocol":1,"call":"status"}`, CodeVersionMismatch, `this command is "".`},
		{"version with a control character", `{"protocol":1,"version":"a\u001bb","call":"status"}`,
			CodeVersionMismatch, `"a\x1bb"`},
		{"unknown field", `{"protocol":1,"version":"0.4.1 (abc)","call":"status","extra":1}`, CodeBadRequest,
			`unknown field "extra"`},
		{"wrong type", `{"protocol":1,"version":"0.4.1 (abc)","call":7}`, CodeBadRequest, "wrong type"},
		{"protocol of the wrong type", `{"protocol":"1","version":"0.4.1 (abc)","call":"status"}`, CodeBadRequest, ""},
		{"data after the object", ok + `{}`, CodeBadRequest, "not valid"},
		{"broken JSON", `{"protocol":1,`, CodeBadRequest, "broken JSON"},
		{"null", `null`, CodeBadRequest, "not one JSON object"},
		{"list", `[]`, CodeBadRequest, "not one JSON object"},
		{"invalid UTF-8", "{\"protocol\":1,\"call\":\"\xff\"}", CodeBadRequest, "UTF-8"},
		{"no call", `{"protocol":1,"version":"0.4.1 (abc)","call":""}`, CodeBadRequest, "names no call"},
	} {
		t.Run(c.name, func(t *testing.T) {
			req, err := DecodeRequest([]byte(c.in), testVersion)
			switch {
			case c.code == "" && err != nil:
				t.Fatalf("DecodeRequest: %v", err)
			case c.code == "" && req.Call == "":
				t.Fatalf("no call in %+v", req)
			case c.code != "" && (err == nil || err.Code != c.code || !strings.Contains(err.Message, c.msg)):
				t.Fatalf("DecodeRequest = %+v, want %s with %q", err, c.code, c.msg)
			}
		})
	}
}

func TestDecodeArgs(t *testing.T) {
	var dst struct{ Name string }
	for _, c := range []struct {
		in   string
		fail bool
	}{
		{``, false}, {`{}`, false}, {`{"name":"a"}`, false}, {`{"other":1}`, true}, {`[]`, true}, {`{"name":1}`, true},
		{`{} {}`, true},
	} {
		if err := DecodeArgs(json.RawMessage(c.in), &dst); (err != nil) != c.fail {
			t.Errorf("DecodeArgs(%q) = %v", c.in, err)
		}
	}
}

func TestErrorExit(t *testing.T) {
	for code, want := range map[string]int{CodeRestartNeeded: ExitRestart, CodeBusy: ExitFail, CodeInternal: ExitFail,
		CodeVersionMismatch: ExitFail} {
		if got := (&Error{Code: code}).Exit(); got != want {
			t.Errorf("%s: exit %d, want %d", code, got, want)
		}
	}
	if (&Error{Message: "m"}).Error() != "m" {
		t.Errorf("Error does not return the message")
	}
}

func TestFrames(t *testing.T) {
	for _, c := range []struct {
		name string
		f    Frame
		want string
	}{
		{"progress", ProgressFrame(0, 0), `{"frame":"progress","done":0,"total":0}`},
		{"end", EndFrame(0, nil), `{"frame":"end","exit":0}`},
		{"end with error", EndFrame(1, &Error{Code: CodeBusy, Message: "m"}),
			`{"frame":"end","exit":1,"error":{"code":"busy","message":"m"}}`},
	} {
		b, err := json.Marshal(c.f)
		if err != nil || string(b) != c.want {
			t.Errorf("%s: %s, %v", c.name, b, err)
		}
		if _, err := decodeFrame(b); err != nil {
			t.Errorf("%s: decodeFrame: %v", c.name, err)
		}
	}
	item, err := ItemFrame(Status{Node: "n"})
	if err != nil || item.Frame != FrameItem {
		t.Fatalf("ItemFrame: %+v, %v", item, err)
	}
	if _, err := ItemFrame(func() {}); err == nil {
		t.Errorf("ItemFrame of a function")
	}
	for _, bad := range []string{`{"frame":"item"}`, `{"frame":"progress","done":1}`, `{"frame":"end"}`,
		`{"frame":"end","exit":1,"error":{"code":"","message":""}}`, `{"frame":"other"}`, `{"frame":"end","exit":0,"x":1}`,
		`{"frame":"item","item":{}} {}`} {
		if _, err := decodeFrame([]byte(bad)); err == nil {
			t.Errorf("decodeFrame(%s) passed", bad)
		}
	}
}

func TestQuoteIfOdd(t *testing.T) {
	for in, want := range map[string]string{"0.4.1 (abc)": "0.4.1 (abc)", "": `""`, "a\nb": `"a\nb"`,
		strings.Repeat("v", 101): `"` + strings.Repeat("v", 100) + `"`} {
		if got := quoteIfOdd(in); got != want {
			t.Errorf("quoteIfOdd(%q) = %q, want %q", in, got, want)
		}
	}
}

// FuzzDecodeFrame feeds the client hostile answer frames: decodeFrame must never panic, and a frame it accepts has a
// known kind with the fields that kind needs.
func FuzzDecodeFrame(f *testing.F) {
	for _, s := range []string{`{"frame":"item","item":{"node":"n1"}}`, `{"frame":"progress","done":1,"total":2}`,
		`{"frame":"end","exit":0}`, `{"frame":"end","exit":1,"error":{"code":"busy","message":"x"}}`,
		`{"frame":"end","exit":1,"error":{}}`, `{"frame":"other"}`, `{"frame":"item","item":null}`, `[]`, `{}{}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		fr, err := decodeFrame(body)
		if err != nil {
			return
		}
		switch fr.Frame {
		case FrameItem:
			if len(fr.Item) == 0 || string(fr.Item) == "null" {
				t.Errorf("an item frame without an item passed: %q", body)
			}
		case FrameProgress:
			if fr.Done == nil || fr.Total == nil {
				t.Errorf("a progress frame without counts passed: %q", body)
			}
		case FrameEnd:
			if fr.Exit == nil || (fr.Error != nil && fr.Error.Code == "") {
				t.Errorf("an end frame without exit or code passed: %q", body)
			}
		default:
			t.Errorf("a frame of the kind %q passed", fr.Frame)
		}
	})
}
