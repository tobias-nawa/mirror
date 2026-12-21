// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
)

// The mirrors of the database: they join the settings of the file at the start and at each reload, and a change
// through the admin API puts them in force without a restart (docs/concepts/07-configuration.md).

// withDatabaseMirrors returns file with the mirrors of the database added, and logs each one that is left out. Taken
// names the mirrors of the database whose names file defines, for dropTaken once the settings are in force.
func (n *node) withDatabaseMirrors(ctx context.Context, file *config.Settings) (*config.Settings, []string, error) {
	res, err := mirrors.Effective(ctx, n.st, file)
	if err != nil {
		return nil, nil, err
	}
	for _, l := range res.Left {
		// The name matches MirrorName of api/openapi.yaml; the reason names keys and never their values.
		n.log.Warn("a mirror of the database does not pass the checks of the config file and is not served; "+
			"change it through the admin API", "mirror", l.Name, "reason", l.Reason)
	}
	return res.Settings, res.Taken, nil
}

// dropTaken removes the mirrors of the database whose names the config file now defines, with their audit log
// entries. The file wins either way: a failure leaves the rows, which the next start or reload removes.
func (n *node) dropTaken(ctx context.Context, log *audit.Log, taken []string) {
	if err := mirrors.Drop(ctx, n.st, log, time.Now(), taken); err != nil {
		n.log.Error("a mirror of the database whose name the config file defines was not removed; the next "+
			"reload tries again", "error", err)
	}
}

// errStopping answers a change of a mirror while mirror starts or stops.
var errStopping = service.NewProblem(service.ProblemUnavailable, "mirror is starting or stopping, and nothing "+
	"changed; try again")

// applyMirrors is the service.ApplyMirrors of the node: under the reload lock, it builds the settings that the
// change leaves, prepares the parts that read the mirrors, stores the change, and only then puts the parts in
// force. A failure before the change is stored changes nothing.
func (n *node) applyMirrors(ctx context.Context, next func(*config.Settings) (*config.Settings, error),
	change func() error) error {
	n.reloadMu.Lock()
	defer n.reloadMu.Unlock()
	if !n.running {
		return errStopping
	}
	cur := n.settings()
	s, err := next(cur)
	if err != nil {
		return err
	}
	r := &reload{n: n, next: s}
	if err := r.prepareCore(ctx, cur); err != nil {
		// The checks of the API passed, so this is a fault of the node, such as a CA that the client cannot
		// read; the error names no value of the request.
		n.log.Error("a change of a mirror could not be prepared", "error", err)
		return service.NewProblem(service.ProblemInternal, "mirror cannot serve the mirror with these keys, and "+
			"nothing changed; the log of the node has the reason")
	}
	if err := change(); err != nil {
		return err
	}
	n.live.Store(s)
	for _, c := range r.commits {
		c()
	}
	n.closeIdle(r.doers)
	return nil
}

// upstreamTestTimeout bounds the test request, connection and answer. Starting value: the header timeout of the
// upstream clients, which a test request that is served at all keeps.
const upstreamTestTimeout = upstreamHeaderTimeout

// maxTestBody bounds the part of the answer that the test request reads. Starting value: a service index of NuGet
// and a config.json of Cargo are a few KiB.
const maxTestBody = 64 << 10

var errUpstreamUnavailable = service.NewProblem(service.ProblemUpstreamUnavailable, "the test request to the "+
	"upstream failed: no connection, a TLS error, a timeout, or an address that the mirror does not allow; nothing "+
	"was saved")

// checkUpstream is the service.CheckUpstream of the node: one test request through a new client with the settings
// of the mirror, which applies the rules of the SSRF-safe client of decision 0029.
func (n *node) checkUpstream(ctx context.Context, name string, m *config.Mirror) error {
	var adapter ecosystem.Adapter
	for _, a := range n.adapters {
		if a.Type() == m.Type {
			adapter = a
		}
	}
	c, err := upstreamClient(n.settings(), m, adapter)
	if err != nil {
		return errUpstreamUnavailable
	}
	defer c.CloseIdleConnections()
	return n.testAndRecord(ctx, name, c, m)
}

// testAndRecord sends the test request of the mirror name through c. A test request that passed is the first fetch
// of a new mirror. One that failed is not recorded: the change is not stored, and the mirror in force keeps its
// upstream.
func (n *node) testAndRecord(ctx context.Context, name string, c service.Doer, m *config.Mirror) error {
	if err := testUpstream(ctx, c, m); err != nil {
		return err
	}
	if n.health != nil {
		n.health.record(name, true)
	}
	return nil
}

// testUpstream sends the test request of m through c: a document that every upstream of the package type serves.
// The answer of an upstream is hostile, so it is read up to maxTestBody and never repeated in the error.
func testUpstream(ctx context.Context, c service.Doer, m *config.Mirror) error {
	ctx, cancel := context.WithTimeout(ctx, upstreamTestTimeout)
	defer cancel()
	probe := testOf(m.Type)
	req, err := http.NewRequestWithContext(ctx, probe.method, strings.TrimSuffix(m.Upstream, "/")+"/"+probe.path, nil)
	if err != nil {
		return errUpstreamUnavailable
	}
	resp, err := c.Do(req)
	if err != nil {
		return errUpstreamUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusInternalServerError {
		return checkFailed("the upstream answered with a server error")
	}
	return probe.check(resp)
}

// checkFailed is the answer for an upstream that answers, but not as its package type does.
func checkFailed(detail string) error {
	return service.NewProblem(service.ProblemUpstreamCheckFailed, detail+"; check the address and the type, "+
		"nothing was saved")
}

// testProbe is the test request of a package type: the method, the path below the upstream, and the check of the
// answer (docs/concepts/08-api.md, "The test request").
type testProbe struct {
	method, path string
	check        func(*http.Response) error
}

// testOf returns the test request of a package type. Each one is a request that the protocol of the type defines
// for every server of it, public or private.
func testOf(typ string) testProbe {
	switch typ {
	case "npm":
		// GET /-/ping answers 200 on the npm registry and on registries that follow it (npm ping).
		return testProbe{http.MethodGet, "-/ping", isOK}
	case "pypi":
		// The upstream is the simple index (PEP 503, PEP 691): HTML or JSON of the simple API.
		return testProbe{http.MethodGet, "", simpleIndex}
	case "cargo":
		// The root of a sparse index holds config.json with dl
		// (https://doc.rust-lang.org/cargo/reference/registry-index.html).
		return testProbe{http.MethodGet, "config.json", jsonWith("dl")}
	case "nuget":
		// The upstream is the service index, with resources (https://learn.microsoft.com/nuget/api/service-index).
		return testProbe{http.MethodGet, "", jsonWith("resources")}
	case "go":
		// The list of versions of a module (https://go.dev/ref/mod#goproxy-protocol): a proxy answers it in plain
		// text, or 404 or 410 for a module it does not serve.
		return testProbe{http.MethodGet, goProbe + "/@v/list", answers(contentIs("text/plain"),
			http.StatusOK, http.StatusNotFound, http.StatusGone)}
	case "maven":
		// The metadata of an artifact (https://maven.apache.org/repositories/metadata.html): a repository answers
		// it, or 404 when it does not hold the artifact, and never with a page of HTML.
		return testProbe{http.MethodHead, mavenProbe, answers(contentIsNot("text/html"), http.StatusOK,
			http.StatusNotFound)}
	}
	return testProbe{http.MethodGet, "", func(*http.Response) error {
		return checkFailed("mirror has no test request for this package type")
	}}
}

// goProbe and mavenProbe are the module and the metadata that the test request asks for. Any proxy answers either
// one, whether it holds it or not.
const (
	goProbe    = "golang.org/x/mod"
	mavenProbe = "junit/junit/maven-metadata.xml"
)

// answers returns a check for one of the statuses and a content type that typeOK accepts.
func answers(typeOK func(string) bool, statuses ...int) func(*http.Response) error {
	return func(resp *http.Response) error {
		if !slices.Contains(statuses, resp.StatusCode) {
			return checkFailed("the upstream answered with a status that its protocol does not use here")
		}
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if !typeOK(mt) {
			return checkFailed("the upstream answered with a content type that its protocol does not use here")
		}
		return nil
	}
}

func contentIs(want string) func(string) bool    { return func(mt string) bool { return mt == want } }
func contentIsNot(html string) func(string) bool { return func(mt string) bool { return mt != html } }

func isOK(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return checkFailed("the upstream did not answer 200")
	}
	return nil
}

func simpleIndex(resp *http.Response) error {
	if err := isOK(resp); err != nil {
		return err
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt != "text/html" && !strings.HasPrefix(mt, "application/vnd.pypi.simple.") {
		return checkFailed("the upstream did not answer with a simple index")
	}
	return nil
}

// jsonWith returns a check for a JSON object with the member key.
func jsonWith(key string) func(*http.Response) error {
	return func(resp *http.Response) error {
		if err := isOK(resp); err != nil {
			return err
		}
		var doc map[string]json.RawMessage
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxTestBody)).Decode(&doc); err != nil || doc[key] == nil {
			return checkFailed("the upstream did not answer with the document of its package type")
		}
		return nil
	}
}
