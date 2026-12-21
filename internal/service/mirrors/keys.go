// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package mirrors

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// Keys are the keys of one mirror that the database holds, by their path below mirrors.<name>., such as upstream,
// policy.cooldown, or cache.mode. A value is a string, a bool, or a []string, as the API and the config file take
// it. The database holds each key as a setting of its own, with the value as JSON (store.Setting).
type Keys map[string]any

// topKeys are the keys of mirrors.<name> outside its tables that a request sets, in the order of the config
// reference. upstream_secret is not among them: no secret is stored yet (see checkSecret). upstream_ca_pem is no key
// of the file; render leaves it out and checkCA checks it.
var topKeys = []string{
	"type", "upstream", "upstream_auth", "upstream_user", "upstream_private_host", "upstream_private_host_reason",
	"upstream_private_host_owner", "upstream_ca_pem", "upstream_plain_http", "upstream_plain_http_reason",
	"upstream_plain_http_owner", "upstream_file_hosts", "upstream_file_hosts_reason", "upstream_file_hosts_owner",
	"pull_without_token", "pull_without_token_reason", "pull_without_token_owner",
}

// policyKeys and cacheKeys are the keys of the tables policy and cache of a mirror that a request sets
// (PolicyTable and CacheTable of api/openapi.yaml).
var (
	policyKeys = []string{
		"cooldown", "dry_run", "dry_run_until", "dry_run_until_reason", "dry_run_until_owner", "install_scripts",
		"external_sources", "external_sources_reason", "external_sources_owner", "reason", "serve_private_namespaces",
		"serve_private_namespaces_reason", "serve_private_namespaces_owner",
	}
	cacheKeys = []string{"mode", "max_size", "max_unused", "max_artifact_size", "metadata_ttl", "stale_if_down"}
)

// known reports whether key is one that a request sets: a key of topKeys, policy. with a key of policyKeys, or cache.
// with a key of cacheKeys. A row with any other key fails closed: the mirror is not loaded.
func known(key string) bool {
	if leaf, ok := strings.CutPrefix(key, "policy."); ok {
		return slices.Contains(policyKeys, leaf)
	}
	if leaf, ok := strings.CutPrefix(key, "cache."); ok {
		return slices.Contains(cacheKeys, leaf)
	}
	return slices.Contains(topKeys, key)
}

// prefix is the start of the key of every setting of the mirror name.
func prefix(name string) string { return "mirrors." + name + "." }

// fromRows reads the keys of the mirror name from its settings. A value that is not a string, a bool, or a list of
// strings is an error: no key of a mirror has another type.
func fromRows(name string, rows []store.Setting) (Keys, error) {
	out := Keys{}
	for _, r := range rows {
		k, ok := strings.CutPrefix(r.Key, prefix(name))
		if !ok || k == "" {
			return nil, errors.New("a setting is not a key of the mirror")
		}
		if !known(k) {
			// The key is not repeated: a row that no build writes is data of unknown origin.
			return nil, errors.New("a setting of the mirror is no key of a mirror, its policy table, or its " +
				"cache table")
		}
		v, err := decodeValue(r.Value)
		if err != nil {
			return nil, fmt.Errorf("the value of a key of the mirror: %w", err)
		}
		out[k] = v
	}
	return out, nil
}

// decodeValue reads the JSON of one stored value.
func decodeValue(raw string) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil, errors.New("not JSON")
	}
	switch x := v.(type) {
	case string, bool:
		return x, nil
	case []any:
		list := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("a list holds a value that is not a string")
			}
			list = append(list, s)
		}
		return list, nil
	}
	return nil, errors.New("not a string, a bool, or a list of strings")
}

// rows returns the settings that hold k for the mirror name, changed by by at at, in the order of their keys.
func (k Keys) rows(name, by string, at time.Time) []store.Setting {
	out := make([]store.Setting, 0, len(k))
	for _, key := range k.sorted() {
		// A string, a bool, or a list of strings always marshals.
		b, _ := json.Marshal(k[key])
		out = append(out, store.Setting{Key: prefix(name) + key, Value: string(b), ChangedBy: by, ChangedAt: at,
			MirrorType: k.text("type")})
	}
	return out
}

func (k Keys) sorted() []string {
	out := make([]string, 0, len(k))
	for key := range k {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// text returns the string value of key, or "".
func (k Keys) text(key string) string {
	s, _ := k[key].(string)
	return s
}

// equal reports whether a and b hold the same keys with the same values.
func equal(a, b Keys) bool {
	if len(a) != len(b) {
		return false
	}
	for key, v := range a {
		w, ok := b[key]
		if !ok {
			return false
		}
		x, _ := json.Marshal(v)
		y, _ := json.Marshal(w)
		if string(x) != string(y) {
			return false
		}
	}
	return true
}

// table returns the keys of k below the table name, such as policy, without the table in their path.
func (k Keys) table(name string) Keys {
	out := Keys{}
	for key, v := range k {
		if rest, ok := strings.CutPrefix(key, name+"."); ok {
			out[rest] = v
		}
	}
	return out
}

// KeysOf returns the members of a request body that a route decoded into v as keys: v is a struct whose fields
// have the JSON names of the schema and omitempty, with pointers for the members a body may leave out, and whose
// members policy and cache are tables. A member in skip, such as name, is left out. A value that is not a string,
// a bool, a list of strings, or a table of them is an error: no member of a mirror has another type.
func KeysOf(v any, skip ...string) (Keys, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode the body: %w", err)
	}
	var top map[string]any
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, errors.New("the body is no object")
	}
	out := Keys{}
	for key, val := range top {
		if slices.Contains(skip, key) {
			continue
		}
		table, isTable := val.(map[string]any)
		if !isTable {
			if err := out.put(key, val); err != nil {
				return nil, err
			}
			continue
		}
		for leaf, lv := range table {
			if err := out.put(key+"."+leaf, lv); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// put sets key to v, a value of encoding/json.
func (k Keys) put(key string, v any) error {
	b, _ := json.Marshal(v)
	val, err := decodeValue(string(b))
	if err != nil {
		return fmt.Errorf("the member %s: %w", key, err)
	}
	k[key] = val
	return nil
}
