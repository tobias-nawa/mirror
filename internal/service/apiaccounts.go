// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The reads of users and tokens for the API (decision 0063): users.read and tokens.read read them, and nothing of
// the API changes them. No answer holds a password hash, a token value, or the hash of a token secret.

// The states of a user in the API (UserState of api/openapi.yaml).
const (
	UserEnabled  = "enabled"
	UserDisabled = "disabled"
)

// UserView is a user as the API shows it.
type UserView struct {
	ID                 int64
	Name, Role, Kind   string
	State              string
	MustChangePassword bool
	// PasswordDisabled: 100 failed logins in a row disabled the password; an OIDC user has none.
	PasswordDisabled bool
	CreatedAt        time.Time
	// Sessions counts the sessions of the user that have not expired, on both ports.
	Sessions int
}

func viewUser(u store.User, sessions map[int64]int) UserView {
	state := UserEnabled
	if u.Disabled {
		state = UserDisabled
	}
	return UserView{ID: u.ID, Name: u.Name, Role: u.Role, Kind: u.Kind, State: state,
		MustChangePassword: u.MustChangePassword, PasswordDisabled: u.PasswordDisabled, CreatedAt: u.CreatedAt,
		Sessions: sessions[u.ID]}
}

// The query parameters of listUsers and listTokens, as api/openapi.yaml names them.
var (
	UserListParams  = []string{"role", "state", "kind", "prefix", "sort", "limit", "cursor"}
	TokenListParams = []string{"kind", "owner", "machine", "state", "sort", "limit", "cursor"}
)

// maxPrefix bounds the prefix filter (parameter Prefix of api/openapi.yaml).
const maxPrefix = 300

// sortOf returns the field of a sort parameter and whether it sorts descending, as "-name" does.
func sortOf(s string) (string, bool) {
	field, desc := strings.CutPrefix(s, "-")
	return field, desc
}

// ListUsers returns one page of the users (listUsers), with the filters of the query.
func (a *API) ListUsers(ctx context.Context, who APICaller, q Query) (Page[UserView], error) {
	if err := a.Require(who, "users.read"); err != nil {
		return Page[UserView]{}, err
	}
	var f [5]string
	var err error
	for i, p := range []struct {
		name, def string
		values    []string
	}{
		{"role", "", []string{"reader", "developer", "security-admin", "admin"}},
		{"state", "", []string{UserEnabled, UserDisabled}},
		{"kind", "", []string{store.UserLocal, store.UserOIDC, store.UserBreakGlass}},
		{"sort", "name", []string{"name", "-name", "created_at", "-created_at"}},
	} {
		if f[i], err = q.Enum(p.name, p.def, p.values...); err != nil {
			return Page[UserView]{}, err
		}
	}
	if f[4], err = q.Text("prefix", maxPrefix, nil); err != nil {
		return Page[UserView]{}, err
	}
	page, err := q.Page(MaxPageSize, "users|"+strings.Join(f[:], "|"))
	if err != nil {
		return Page[UserView]{}, err
	}
	users, err := a.st.Users(ctx)
	if err != nil {
		return Page[UserView]{}, a.readFailed("the users", err)
	}
	sessions, err := a.sessionCounts(ctx)
	if err != nil {
		return Page[UserView]{}, err
	}
	field, desc := sortOf(f[3])
	var all []sortable[UserView]
	for _, u := range users {
		v := viewUser(u, sessions)
		// A user name is compared without ASCII case, as the database compares it.
		if !keep(f[0], v.Role) || !keep(f[1], v.State) || !keep(f[2], v.Kind) ||
			!strings.HasPrefix(strings.ToLower(v.Name), strings.ToLower(f[4])) {
			continue
		}
		key := strings.ToLower(v.Name)
		if field == "created_at" {
			key = sortKeyTime(v.CreatedAt)
		}
		all = append(all, sortable[UserView]{key: key, id: sortKeyInt(v.ID), item: v})
	}
	return listPage(a, all, desc, page)
}

// sessionCounts returns the number of sessions of each user that have not reached their end, on both ports. The
// idle timeout can end a counted session earlier; the next request or sweep of the session ends it.
func (a *API) sessionCounts(ctx context.Context) (map[int64]int, error) {
	sessions, err := a.st.Sessions(ctx)
	if err != nil {
		return nil, a.readFailed("the sessions", err)
	}
	now := a.now()
	out := map[int64]int{}
	for _, s := range sessions {
		if s.ExpiresAt.After(now) {
			out[s.UserID]++
		}
	}
	return out, nil
}

// keep reports whether a filter that is empty or equal to v keeps v.
func keep(filter, v string) bool { return filter == "" || filter == v }

// GetUser returns one user (getUser); rawID is the path parameter.
func (a *API) GetUser(ctx context.Context, who APICaller, rawID string) (UserView, error) {
	if err := a.Require(who, "users.read"); err != nil {
		return UserView{}, err
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != rawID {
		return UserView{}, invalid("id", "the id of a user is a whole number from 1")
	}
	u, err := a.st.User(ctx, id)
	if err != nil {
		return UserView{}, a.readFailed("the user", err)
	}
	sessions, err := a.sessionCounts(ctx)
	if err != nil {
		return UserView{}, err
	}
	return viewUser(u, sessions), nil
}

// ListTokens returns one page of the tokens of every user and the machine tokens (listTokens).
func (a *API) ListTokens(ctx context.Context, who APICaller, q Query) (Page[TokenView], error) {
	if err := a.Require(who, "tokens.read"); err != nil {
		return Page[TokenView]{}, err
	}
	f, err := tokenFilters(q)
	if err != nil {
		return Page[TokenView]{}, err
	}
	page, err := q.Page(MaxPageSize, "tokens|"+f.binding())
	if err != nil {
		return Page[TokenView]{}, err
	}
	tokens, err := a.st.Tokens(ctx)
	if err != nil {
		return Page[TokenView]{}, a.readFailed("the tokens", err)
	}
	now := a.now()
	field, desc := sortOf(f.sort)
	var all []sortable[store.Token]
	for _, t := range tokens {
		if !f.keeps(t, ViewToken(t, nil, now)) {
			continue
		}
		key := sortKeyTime(t.ExpiresAt)
		switch field {
		case "name":
			key = t.Name
		case "created_at":
			key = sortKeyTime(t.CreatedAt)
		}
		all = append(all, sortable[store.Token]{key: key, id: t.ID, item: t})
	}
	got, err := listPage(a, all, desc, page)
	if err != nil {
		return Page[TokenView]{}, err
	}
	owners, err := a.owners(ctx, got.Items)
	if err != nil {
		return Page[TokenView]{}, err
	}
	out := Page[TokenView]{Items: make([]TokenView, 0, len(got.Items)), Next: got.Next}
	for _, t := range got.Items {
		out.Items = append(out.Items, ViewToken(t, owners[t.OwnerID], now))
	}
	return out, nil
}

// tokenFilter holds the filters of listTokens.
type tokenFilter struct {
	kind, state, sort string
	owner             int64
	machine, machSet  bool
}

func tokenFilters(q Query) (tokenFilter, error) {
	var f tokenFilter
	var err error
	if f.kind, err = q.Enum("kind", "", "pull", "api"); err != nil {
		return f, err
	}
	if f.state, err = q.Enum("state", "", TokenActive, TokenRotated, TokenExpired, TokenRevoked); err != nil {
		return f, err
	}
	if f.sort, err = q.Enum("sort", "expires_at", "expires_at", "-expires_at", "name", "-name", "created_at",
		"-created_at"); err != nil {
		return f, err
	}
	if f.owner, err = q.Int("owner", 1, 1<<62, 0); err != nil {
		return f, err
	}
	if f.machine, f.machSet, err = q.Bool("machine"); err != nil {
		return f, err
	}
	if f.owner != 0 && f.machSet {
		// api/openapi.yaml, listTokens: owner is "not together with machine".
		return f, invalid("owner", "owner and machine cannot be used together; send one of them")
	}
	return f, nil
}

func (f tokenFilter) binding() string {
	return strings.Join([]string{f.kind, f.state, f.sort, strconv.FormatInt(f.owner, 10),
		strconv.FormatBool(f.machSet), strconv.FormatBool(f.machine)}, "|")
}

func (f tokenFilter) keeps(t store.Token, v TokenView) bool {
	switch {
	case !keep(f.kind, t.Kind), !keep(f.state, v.State):
		return false
	case f.owner != 0 && t.OwnerID != f.owner:
		return false
	case f.machSet && f.machine != (t.OwnerID == 0):
		return false
	}
	return true
}

// tokenIDPattern is TokenId of api/openapi.yaml.
var tokenIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// GetToken returns one token (getToken), never its value; rawID is the path parameter.
func (a *API) GetToken(ctx context.Context, who APICaller, rawID string) (TokenView, error) {
	if err := a.Require(who, "tokens.read"); err != nil {
		return TokenView{}, err
	}
	if !tokenIDPattern.MatchString(rawID) {
		return TokenView{}, invalid("id", "the id of a token is 16 characters 0 to 9 and a to f")
	}
	t, err := a.st.Token(ctx, rawID)
	if err != nil {
		return TokenView{}, a.readFailed("the token", err)
	}
	owners, err := a.owners(ctx, []store.Token{t})
	if err != nil {
		return TokenView{}, err
	}
	return ViewToken(t, owners[t.OwnerID], a.now()), nil
}

// nameReader reads the names of users and tokens by id; *store.Store is one. The lists of the API read through it
// only the ids on their page, so a page costs no unsealed password hash and no list of scopes.
type nameReader interface {
	UserNames(ctx context.Context, ids []int64) (map[int64]string, error)
	TokenNames(ctx context.Context, ids []string) (map[string]store.TokenName, error)
}

// owners returns the owners of the personal tokens among tokens by id.
func (a *API) owners(ctx context.Context, tokens []store.Token) (map[int64]*UserRef, error) {
	out, err := ownersOf(ctx, a.st, tokens)
	if err != nil {
		return nil, a.readFailed("the names of users", err)
	}
	return out, nil
}

// ownersOf reads the names of the owners of the personal tokens among tokens, and of no other user.
func ownersOf(ctx context.Context, r nameReader, tokens []store.Token) (map[int64]*UserRef, error) {
	var ids []int64
	for _, t := range tokens {
		if t.OwnerID != 0 && !slices.Contains(ids, t.OwnerID) {
			ids = append(ids, t.OwnerID)
		}
	}
	names, err := r.UserNames(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]*UserRef, len(names))
	for id, name := range names {
		out[id] = &UserRef{ID: id, Name: name}
	}
	return out, nil
}

// adminPerson returns the person of a session of the admin port. Accounts change on the admin web UI only: a security
// admin or admin who logs in on the user port gets only what the user port offers
// (docs/concepts/05-roles-and-auth.md).
func adminPerson(who APICaller) (auth.Person, error) {
	p, err := sessionPerson(who)
	if err == nil && who.port != AdminAPIPort {
		return auth.Person{}, NewProblem(ProblemForbidden, "this change is made on the admin web UI only")
	}
	return p, err
}

// NewUser is a local account that an admin adds in the web UI; the user changes the password at the first login.
type NewUser struct {
	Name, Role, Password string
}

// BreakGlassSecret is the secret of the break-glass admin; it is shown once.
type BreakGlassSecret = auth.Secret

// AddUser creates a local account and returns its id. It needs users.write.
func (w *Web) AddUser(ctx context.Context, who APICaller, u NewUser) (int64, error) {
	if _, err := adminPerson(who); err != nil {
		return 0, err
	}
	// users.write comes before the name check: a person without it must not learn which names exist.
	if err := w.api.Require(who, "users.write"); err != nil {
		return 0, err
	}
	role, err := auth.ParseRole(u.Role)
	if err != nil {
		return 0, NewProblem(ProblemInvalidRequest, "the role is not one of reader, developer, security-admin, admin")
	}
	// The name is checked here so that a taken name gets already-exists; the unique index of the store still
	// refuses a name that another change takes in between.
	users, err := w.api.st.Users(ctx)
	if err != nil {
		return 0, w.api.readFailed("the users", err)
	}
	for _, x := range users {
		if strings.EqualFold(x.Name, u.Name) {
			return 0, NewProblem(ProblemAlreadyExists, "name "+u.Name+" exists")
		}
	}
	if strings.EqualFold(u.Name, "break-glass") {
		return 0, NewProblem(ProblemInvalidRequest, "name break-glass is kept for the break-glass admin")
	}
	id, err := w.m.CreateUser(ctx, who.actor, auth.NewUser{Name: u.Name, Role: role, Password: u.Password})
	return id, w.refused("add a user", err)
}

// SetUserRole gives user id a new role and ends the user's sessions. It needs users.write.
func (w *Web) SetUserRole(ctx context.Context, who APICaller, id int64, role string) error {
	if _, err := adminPerson(who); err != nil {
		return err
	}
	r, err := auth.ParseRole(role)
	if err != nil {
		return NewProblem(ProblemInvalidRequest, "the role is not one of reader, developer, security-admin, admin")
	}
	return w.refused("change a role", w.m.SetRole(ctx, who.actor, id, r))
}

// SetUserDisabled disables or enables user id. It needs users.write.
func (w *Web) SetUserDisabled(ctx context.Context, who APICaller, id int64, disabled bool) error {
	if _, err := adminPerson(who); err != nil {
		return err
	}
	return w.refused("disable a user", w.m.SetDisabled(ctx, who.actor, id, disabled))
}

// SetOneTimePassword sets a password that user id changes at the next login, and ends the user's sessions.
func (w *Web) SetOneTimePassword(ctx context.Context, who APICaller, id int64, password string) error {
	if _, err := adminPerson(who); err != nil {
		return err
	}
	return w.refused("set a password", w.m.ResetPassword(ctx, who.actor, id, password))
}

// EndUserSessions ends every session of user id on both ports and returns how many ended.
func (w *Web) EndUserSessions(ctx context.Context, who APICaller, id int64) (int64, error) {
	if _, err := adminPerson(who); err != nil {
		return 0, err
	}
	n, err := w.m.EndSessions(ctx, who.actor, id)
	return n, w.refused("end sessions", err)
}

// NewBreakGlass creates the break-glass admin, or rotates its secret when it exists, and returns the secret once.
func (w *Web) NewBreakGlass(ctx context.Context, who APICaller, rotate bool) (BreakGlassSecret, error) {
	if _, err := adminPerson(who); err != nil {
		return BreakGlassSecret{}, err
	}
	var secret BreakGlassSecret
	var err error
	if rotate {
		secret, err = w.m.RotateBreakGlass(ctx, who.actor)
	} else {
		secret, err = w.m.CreateBreakGlass(ctx, who.actor)
	}
	return secret, w.refused("set the break-glass secret", err)
}
