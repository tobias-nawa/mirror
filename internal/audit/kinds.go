// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import "slices"

// Kind says what an entry records. The list is fixed: the database holds the same list (table audit_kinds), and a
// new kind comes with a migration that adds it.
type Kind string

// The kinds of entries.
const (
	AlertAcknowledge     Kind = "alert.acknowledge"
	AlertClear           Kind = "alert.clear"
	AlertRaise           Kind = "alert.raise"
	CacheEvict           Kind = "cache.evict"
	CachePin             Kind = "cache.pin"
	CacheUnpin           Kind = "cache.unpin"
	ClusterPortClose     Kind = "cluster.port-close"
	ClusterPortOpen      Kind = "cluster.port-open"
	ConfigReload         Kind = "config.reload"
	ConfigStart          Kind = "config.start"
	ExemptionApprove     Kind = "exemption.approve"
	ExemptionAsk         Kind = "exemption.ask"
	ExemptionGrant       Kind = "exemption.grant"
	ExemptionReject      Kind = "exemption.reject"
	ExemptionRevoke      Kind = "exemption.revoke"
	ExemptionShorten     Kind = "exemption.shorten"
	ExemptionWithdraw    Kind = "exemption.withdraw"
	FeedUpdate           Kind = "feed.update"
	Login                Kind = "login"
	LoginFail            Kind = "login.fail"
	Logout               Kind = "logout"
	MalwareMark          Kind = "malware.mark"
	MalwareRelease       Kind = "malware.release"
	MirrorAdd            Kind = "mirror.add"
	MirrorChange         Kind = "mirror.change"
	MirrorRemove         Kind = "mirror.remove"
	NamespaceAdd         Kind = "namespace.add"
	NamespaceRemove      Kind = "namespace.remove"
	PackageBlock         Kind = "package.block"
	PackageFirstDownload Kind = "package.first-download"
	PackageServe         Kind = "package.serve"
	PolicyAllow          Kind = "policy.allow"
	PolicyAllowRemove    Kind = "policy.allow-remove"
	PolicyDeny           Kind = "policy.deny"
	PolicyDenyRemove     Kind = "policy.deny-remove"
	PublishTimeChange    Kind = "publish-time.change"
	QuarantineDelete     Kind = "quarantine.delete"
	QuarantineDownload   Kind = "quarantine.download"
	SessionEnd           Kind = "session.end"
	SettingChange        Kind = "setting.change"
	TokenCreate          Kind = "token.create"
	TokenRevoke          Kind = "token.revoke"
	TokenRotate          Kind = "token.rotate"
	UserChange           Kind = "user.change"
	UserCreate           Kind = "user.create"
	UserDisable          Kind = "user.disable"
	UserEnable           Kind = "user.enable"
	UserLanguage         Kind = "user.language"
	UserPassword         Kind = "user.password"
	// MalwareReleaseRemove is the removal of a release through the admin API (migration 14).
	MalwareReleaseRemove Kind = "malware.release-remove"
)

var kinds = []Kind{
	AlertAcknowledge, AlertClear, AlertRaise, CacheEvict, CachePin, CacheUnpin, ClusterPortClose, ClusterPortOpen,
	ConfigReload, ConfigStart,
	ExemptionApprove, ExemptionAsk, ExemptionGrant, ExemptionReject, ExemptionRevoke, ExemptionShorten,
	ExemptionWithdraw, FeedUpdate,
	Login, LoginFail, Logout, MalwareMark, MalwareRelease, MalwareReleaseRemove, MirrorAdd, MirrorChange, MirrorRemove,
	NamespaceAdd, NamespaceRemove, PackageBlock, PackageFirstDownload, PackageServe, PolicyAllow, PolicyAllowRemove,
	PolicyDeny, PolicyDenyRemove,
	PublishTimeChange, QuarantineDelete, QuarantineDownload, SessionEnd, SettingChange, TokenCreate, TokenRevoke,
	TokenRotate, UserChange, UserCreate, UserDisable, UserEnable, UserLanguage, UserPassword,
}

// Kinds returns every kind, in order.
func Kinds() []Kind { return slices.Clone(kinds) }

// Known reports whether k is a kind of the list.
func (k Kind) Known() bool {
	_, found := slices.BinarySearch(kinds, k)
	return found
}

// PullKinds are the kinds of a file handed out, a download from quarantine included: what `mirror audit export
// --kind pull` selects (docs/concepts/11-host-operation.md, Audit export).
func PullKinds() []Kind { return []Kind{PackageFirstDownload, PackageServe, QuarantineDownload} }

// ChangeKinds are the kinds of a change of state: every kind except a pull, a block, and a login or logout, which
// record a request and change nothing. `mirror audit export --kind change` selects them.
func ChangeKinds() []Kind {
	return slices.DeleteFunc(Kinds(), func(k Kind) bool {
		return slices.Contains(PullKinds(), k) || slices.Contains([]Kind{PackageBlock, Login, LoginFail, Logout}, k)
	})
}

// packageKinds name a package on a mirror, so their entries need both. A quarantined file belongs to no one mirror,
// so quarantine.download and quarantine.delete name the package where a quarantine mark gives one, and the file by
// its sha256 always.
var packageKinds = []Kind{PackageBlock, PackageFirstDownload, PackageServe, PublishTimeChange, MalwareRelease,
	MalwareReleaseRemove, ExemptionApprove, ExemptionAsk, ExemptionGrant, ExemptionReject, ExemptionRevoke,
	ExemptionShorten, ExemptionWithdraw}

// Port is where a request came in.
type Port string

// The ports. A job of mirror has no port.
const (
	NoPort         Port = ""
	RepositoryPort Port = "repository"
	UserPort       Port = "user"
	AdminPort      Port = "admin"
	// LocalSocket is the local socket of the command line and the terminal UI (decision 0034).
	LocalSocket Port = "local"
)

func (p Port) known() bool {
	switch p {
	case NoPort, RepositoryPort, UserPort, AdminPort, LocalSocket:
		return true
	}
	return false
}
