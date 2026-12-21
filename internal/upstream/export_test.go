// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

// NewLoopbackClient is New for the tests of package upstream_test, whose servers listen on 127.0.0.1: every name in
// hosts resolves to 127.0.0.1, and that address counts as private, so a target needs PrivateHost to reach it. The
// hooks stay unexported, and this file is compiled only for the tests of this folder.
func NewLoopbackClient(opts Options, hosts ...string) (*Client, error) {
	res := newResolver()
	for _, h := range hosts {
		res.add(h, addrs("127.0.0.1"))
	}
	return newClient(opts, hooks{classify: loopbackAs(classPrivate), resolver: res})
}
