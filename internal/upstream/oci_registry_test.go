// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The test registry and its token server answer under these names, which upstream.NewLoopbackClient resolves to
// 127.0.0.1. The certificate of a test server (net/http/internal/testcert) is valid for *.example.com.
const (
	regHost  = "registry.example.com"
	authHost = "auth.example.com"
	ociRepo  = "library/alpine"
	// regPage is the page size of the tag list when the request names none: a registry may page on its own
	// (https://github.com/opencontainers/distribution-spec/blob/v1.1.0/spec.md#listing-tags).
	regPage = 2
)

// Media types of an image, from the image specification
// (https://github.com/opencontainers/image-spec/blob/v1.1.0/media-types.md).
const (
	mediaManifest = "application/vnd.oci.image.manifest.v1+json"
	mediaConfig   = "application/vnd.oci.image.config.v1+json"
	mediaLayer    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// image is a manifest with its config and one layer, which a container client can unpack.
type image struct {
	manifest []byte
	blobs    map[string][]byte
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (im image) digest() string { return digestOf(im.manifest) }

// newImage returns an image whose layer holds one file with seed, so two seeds give two digests. The config names
// the architecture of the test, so a client pulls it without a platform flag.
func newImage(t *testing.T, seed string) image {
	t.Helper()
	var tarred bytes.Buffer
	tw := tar.NewWriter(&tarred)
	body := []byte("seed " + seed + "\n")
	err := tw.WriteHeader(&tar.Header{Name: "mirror-test.txt", Mode: 0o644, Size: int64(len(body)),
		Typeflag: tar.TypeReg, ModTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err == nil {
		_, err = tw.Write(body)
	}
	if err == nil {
		err = tw.Close()
	}
	var layer bytes.Buffer
	gz := gzip.NewWriter(&layer)
	if err == nil {
		_, err = gz.Write(tarred.Bytes())
	}
	if err == nil {
		err = gz.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"architecture":%q,"os":"linux","rootfs":{"type":"layers","diff_ids":[%q]},"config":{}}`,
		runtime.GOARCH, digestOf(tarred.Bytes()))
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},`+
		`"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`, mediaManifest, mediaConfig, digestOf([]byte(config)),
		len(config), mediaLayer, digestOf(layer.Bytes()), layer.Len())
	return image{manifest: []byte(manifest), blobs: map[string][]byte{
		digestOf([]byte(config)): []byte(config), digestOf(layer.Bytes()): layer.Bytes()}}
}

// registry is an upstream registry with token authentication, as Docker Hub has it: each request without the
// Bearer token of the token server gets a challenge that names the token server, on another host
// (https://distribution.github.io/distribution/spec/auth/token/).
type registry struct {
	srv   *httptest.Server
	mu    sync.Mutex
	tags  map[string]string
	docs  map[string][]byte
	token string
	// asked counts the token requests; tokenAuth is the Authorization header of any of them.
	asked     int
	tokenAuth string
	lists     int
}

func newRegistry(t *testing.T) *registry {
	r := &registry{tags: map[string]string{}, docs: map[string][]byte{}, token: "registry-token-" + t.Name()}
	r.srv = httptest.NewTLSServer(r)
	t.Cleanup(r.srv.Close)
	return r
}

// port is the port both names answer on.
func (r *registry) port() uint16 {
	_, p, _ := net.SplitHostPort(r.srv.Listener.Addr().String())
	n, _ := strconv.ParseUint(p, 10, 16)
	return uint16(n)
}

// push points tag at im.
func (r *registry) push(tag string, im image) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tags[tag] = im.digest()
	r.docs[im.digest()] = im.manifest
	for d, b := range im.blobs {
		r.docs[d] = b
	}
}

func (r *registry) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	host, _, _ := net.SplitHostPort(q.Host)
	if host == authHost {
		r.serveToken(w, q)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	path := strings.TrimPrefix(q.URL.Path, "/v2/"+ociRepo+"/")
	if q.Header.Get("Authorization") != "Bearer "+r.token {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="https://%s:%d/token",service=%q,`+
			`scope="repository:%s:pull"`, authHost, r.port(), regHost, ociRepo))
		http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
		return
	}
	switch {
	case path == "tags/list":
		r.serveTags(w, q)
	case strings.HasPrefix(path, "manifests/"):
		ref := strings.TrimPrefix(path, "manifests/")
		if d, ok := r.tags[ref]; ok {
			ref = d
		}
		if !strings.Contains(q.Header.Get("Accept"), mediaManifest) {
			// A registry may refuse a manifest whose media type the request does not accept.
			http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
			return
		}
		r.serveDoc(w, ref, mediaManifest)
	case strings.HasPrefix(path, "blobs/"):
		r.serveDoc(w, strings.TrimPrefix(path, "blobs/"), "application/octet-stream")
	default:
		http.NotFound(w, q)
	}
}

func (r *registry) serveDoc(w http.ResponseWriter, digest, mediaType string) {
	b, ok := r.docs[digest]
	if !ok {
		http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// serveTags answers one page of the tag list, in lexical order, with a Link to the next page.
func (r *registry) serveTags(w http.ResponseWriter, q *http.Request) {
	r.lists++
	n, err := strconv.Atoi(q.URL.Query().Get("n"))
	if err != nil || n < 1 {
		n = regPage
	}
	var tags []string
	for tag := range r.tags {
		if tag > q.URL.Query().Get("last") {
			tags = append(tags, tag)
		}
	}
	slices.Sort(tags)
	if len(tags) > n {
		tags = tags[:n]
		next := url.Values{"n": {strconv.Itoa(n)}, "last": {tags[n-1]}}
		w.Header().Set("Link", fmt.Sprintf(`</v2/%s/tags/list?%s>; rel="next"`, ociRepo, next.Encode()))
	}
	b, _ := json.Marshal(map[string]any{"name": ociRepo, "tags": tags})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// serveToken is the token server: a token for the pull of the repository, and only that.
func (r *registry) serveToken(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked++
	if a := q.Header.Get("Authorization"); a != "" {
		r.tokenAuth = a
	}
	if q.URL.Path != "/token" || q.URL.Query().Get("service") != regHost ||
		q.URL.Query().Get("scope") != "repository:"+ociRepo+":pull" {
		http.Error(w, "unknown scope", http.StatusForbidden)
		return
	}
	b, _ := json.Marshal(map[string]any{"token": r.token, "expires_in": 300})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// tokenState returns the number of token requests and the Authorization header any of them carried.
func (r *registry) tokenState() (int, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked, r.tokenAuth
}
