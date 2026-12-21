// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"strings"
)

// Limits of a WWW-Authenticate field, which comes from the upstream and is hostile. Starting values: a challenge of
// Docker Hub has 3 parameters and about 120 bytes.
const (
	maxChallengeBytes  = 4096
	maxChallenges      = 8
	maxChallengeParams = 16
)

// challenge is one challenge of a WWW-Authenticate field: the scheme in lower case and its parameters, with names
// in lower case (RFC 9110, section 11.2: both are case-insensitive).
type challenge struct {
	scheme string
	params map[string]string
}

// bearerChallenge is the Bearer challenge of a 401 answer of a registry (RFC 6750, section 3; the token
// authentication of the distribution specification, https://distribution.github.io/distribution/spec/auth/token/):
// realm is the URL of the token server, service and scope go to it as they are.
type bearerChallenge struct {
	realm, service, scope string
}

// findBearer returns the first Bearer challenge with a realm in the WWW-Authenticate field lines values. A line
// that does not parse is skipped whole, so a broken line never lends parameters to another challenge.
func findBearer(values []string) (bearerChallenge, bool) {
	for _, v := range values {
		for _, c := range parseChallenges(v) {
			if c.scheme != "bearer" || c.params["realm"] == "" {
				continue
			}
			return bearerChallenge{realm: c.params["realm"], service: c.params["service"],
				scope: c.params["scope"]}, true
		}
	}
	return bearerChallenge{}, false
}

// parseChallenges reads one line of WWW-Authenticate (RFC 9110, section 11.6.1):
//
//	challenge  = auth-scheme [ 1*SP #auth-param ]
//	auth-param = token BWS "=" BWS ( token / quoted-string )
//
// A token after a comma starts a new challenge unless "=" follows it. A challenge in the token68 form, a parameter
// named twice, a parameter before the first scheme, or any byte outside the grammar makes the whole line nil.
func parseChallenges(s string) []challenge {
	if len(s) > maxChallengeBytes {
		return nil
	}
	p := &challengeParser{s: s}
	var out []challenge
	for {
		p.skip(" \t,")
		if p.end() {
			return out
		}
		name := p.token()
		if name == "" {
			return nil
		}
		p.skip(" \t")
		if !p.next('=') {
			if len(out) == maxChallenges {
				return nil
			}
			out = append(out, challenge{scheme: strings.ToLower(name), params: map[string]string{}})
			continue
		}
		p.skip(" \t")
		value, ok := p.value()
		if !ok || len(out) == 0 {
			return nil
		}
		params := out[len(out)-1].params
		key := strings.ToLower(name)
		if _, dup := params[key]; dup || len(params) == maxChallengeParams {
			return nil
		}
		params[key] = value
	}
}

// challengeParser reads a field value byte by byte.
type challengeParser struct {
	s   string
	pos int
}

func (p *challengeParser) end() bool { return p.pos >= len(p.s) }

func (p *challengeParser) skip(set string) {
	for !p.end() && strings.IndexByte(set, p.s[p.pos]) >= 0 {
		p.pos++
	}
}

// next consumes c when it is the next byte.
func (p *challengeParser) next(c byte) bool {
	if !p.end() && p.s[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

// token reads 1*tchar (RFC 9110, section 5.6.2), or returns "".
func (p *challengeParser) token() string {
	start := p.pos
	for !p.end() && isTchar(p.s[p.pos]) {
		p.pos++
	}
	return p.s[start:p.pos]
}

// value reads a token or a quoted-string (RFC 9110, section 5.6.4). A quoted-string ends at its closing quote, a
// backslash takes the next byte as it is, and no control byte but HTAB is allowed.
func (p *challengeParser) value() (string, bool) {
	if !p.next('"') {
		v := p.token()
		return v, v != ""
	}
	var b strings.Builder
	for !p.end() {
		c := p.s[p.pos]
		p.pos++
		switch {
		case c == '"':
			return b.String(), true
		case c == '\\':
			if p.end() || isControl(p.s[p.pos]) {
				return "", false
			}
			b.WriteByte(p.s[p.pos])
			p.pos++
		case isControl(c):
			return "", false
		default:
			b.WriteByte(c)
		}
	}
	return "", false
}

// isTchar reports whether c may stand in a token: letters, digits, and "!#$%&'*+-.^_`|~" (RFC 9110, section
// 5.6.2).
func isTchar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// isControl reports whether c is a control byte other than HTAB, or DEL.
func isControl(c byte) bool { return c < 0x20 && c != '\t' || c == 0x7f }
