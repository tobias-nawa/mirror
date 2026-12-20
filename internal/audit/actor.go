// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Actor is who did what an entry records. The zero Actor is no actor: Append refuses it, and a filter with it
// selects every actor.
type Actor struct {
	// text is the stored form, such as token:<id>.
	text string
}

// System is mirror itself, for a job such as the feed update.
var System = Actor{text: "system"}

// The prefixes of the stored form.
const (
	userPrefix    = "user:"
	tokenPrefix   = "token:"
	localPrefix   = "local:"
	addressPrefix = "address:"
)

// maxActorID bounds the id of an actor, so the stored form fits the 300 bytes of the schema.
const maxActorID = 256

// User is the user with the id of table users.
func User(id int64) Actor {
	if id < 1 {
		return Actor{}
	}
	return Actor{text: userPrefix + strconv.FormatInt(id, 10)}
}

// Token is the token with the id; never pass the whole token, which holds its secret. Append refuses an actor whose
// id has the form of a token.
func Token(id string) Actor { return Actor{text: tokenPrefix + id} }

// Local is the operator on the host, named by the operating system account of the caller of the local socket
// (decision 0034, docs/concepts/11-host-operation.md, What goes to the audit log): local:<name>, or local:<id> with
// the user id (Linux and macOS) or the SID (Windows) when the name is unknown or breaks the text rules of the log.
func Local(name, id string) Actor {
	if name != "" && checkText("the name of the account", name, maxActorID-len(localPrefix)) == nil {
		return Actor{text: localPrefix + name}
	}
	return Actor{text: localPrefix + id}
}

// Client is the address of a client that pulled without a token (decision 0029).
func Client(addr netip.Addr) Actor {
	if !addr.IsValid() {
		return Actor{}
	}
	return Actor{text: addressPrefix + addr.Unmap().String()}
}

// String returns the stored form: user:<id>, token:<id>, local:<operating system user>, address:<client address>,
// or system.
func (a Actor) String() string { return a.text }

// IsZero reports whether a is no actor.
func (a Actor) IsZero() bool { return a.text == "" }

// ParseActor reads the stored form of an actor.
func ParseActor(s string) (Actor, error) {
	a := Actor{text: s}
	if err := a.check(); err != nil {
		return Actor{}, err
	}
	return a, nil
}

func (a Actor) check() error {
	if a.text == System.text {
		return nil
	}
	prefix, id, ok := strings.Cut(a.text, ":")
	if !ok || id == "" {
		return errors.New("the actor is not user:<id>, token:<id>, local:<user>, address:<address>, or system")
	}
	if len(id) > maxActorID {
		return fmt.Errorf("the id of the actor has %d bytes; at most %d", len(id), maxActorID)
	}
	switch prefix + ":" {
	case userPrefix:
		if n, err := strconv.ParseInt(id, 10, 64); err != nil || n < 1 || strconv.FormatInt(n, 10) != id {
			return errors.New("the actor names a user by a number that is not a user id")
		}
	case addressPrefix:
		if addr, err := netip.ParseAddr(id); err != nil || addr.Zone() != "" || addr.Unmap().String() != id {
			return errors.New("the actor names a client by a text that is not an address in its normal form")
		}
	case tokenPrefix, localPrefix:
		return checkText("the id of the actor", id, maxActorID)
	default:
		return errors.New("the actor is not user:<id>, token:<id>, local:<user>, address:<address>, or system")
	}
	return nil
}
