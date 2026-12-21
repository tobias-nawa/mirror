// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// waitFor polls cond until it holds or 5 seconds pass.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the condition did not hold within 5 seconds")
		}
	}
}

// TestConnectCallerGoesAway starts a login while the discovery hangs and drops it. The drop must neither stop the
// discovery nor count as a failure of the provider, and the other logins wait for the one discovery in flight
// without a second request.
func TestConnectCallerGoesAway(t *testing.T) {
	m := newMock(t)
	gate := make(chan struct{})
	m.set(func(m *mockProvider) { m.gate = gate })
	c := m.client(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, _, err := c.Begin(ctx, testCallback)
		first <- err
	}()
	waitFor(t, func() bool { return m.discoveryCount() == 1 })
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("error of the dropped login %v, want context.Canceled", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Go(func() {
			_, _, err := c.Begin(context.Background(), testCallback)
			errs <- err
		})
	}
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("login after the drop: %v", err)
		}
	}
	if n := m.discoveryCount(); n != 1 {
		t.Errorf("%d discoveries, want 1", n)
	}
}

// TestConnectMaxAge checks that a discovery and its key set are fetched again after maxConnectionAge, and that a
// provider that cannot be discovered then is not used any longer.
func TestConnectMaxAge(t *testing.T) {
	m := newMock(t)
	c := m.client(t, "")
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
	m.clock.add(maxConnectionAge)
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
	if n := m.discoveryCount(); n != 2 {
		t.Errorf("%d discoveries after a day, want 2", n)
	}
	m.set(func(m *mockProvider) { m.down = true })
	m.clock.add(maxConnectionAge)
	if _, err := login(t, m, c, nil); !errors.Is(err, ErrProviderDown) {
		t.Errorf("error %v with a provider that is down after a day, want ErrProviderDown", err)
	}
}

// TestFlowRotationWithoutKID rotates the one key of a provider that names no kid. The failed signature makes the
// client fetch the key set again, as for an unknown kid.
func TestFlowRotationWithoutKID(t *testing.T) {
	k := keysOnce()
	m := newMock(t)
	noKID := func(jwk map[string]any) []map[string]any {
		delete(jwk, "kid")
		return []map[string]any{jwk}
	}
	m.set(func(m *mockProvider) { m.noKID, m.keys = true, noKID(rsaJWK("", &k.rsa.PublicKey)) })
	c := m.client(t, "")
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatal(err)
	}
	m.set(func(m *mockProvider) { m.key, m.keys = k.rsa2, noKID(rsaJWK("", &k.rsa2.PublicKey)) })
	m.clock.add(retryGap)
	if _, err := login(t, m, c, nil); err != nil {
		t.Fatalf("login after the rotation: %v", err)
	}
}
