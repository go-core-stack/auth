// Copyright © 2025-2026 Prabhjot Singh Sethi, All Rights reserved
// Author: Prabhjot Singh Sethi <prabhjot.sethi@gmail.com>

package oauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-core-stack/core/errors"
	"github.com/go-core-stack/core/table"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// --- fakes ---

// fakeTokenStore is an in-memory tokenStore recording access counts so tests can
// assert persistence, deletion, and listing. Find returns a copy so a caller
// mutating the result does not leak into the store before Update.
type fakeTokenStore struct {
	entries     map[TokenKey]*TokenEntry
	served      map[TokenKey]TokenEntry // what Find last returned, per key
	findCalls   int
	updateCalls int
	deleteCalls int
	lastFilter  any
	deleteErr   error
	// filterDeletes counts DeleteByFilter calls and filterDeleteErr, when set,
	// makes DeleteByFilter fail — distinct from the point-delete deleteErr above.
	filterDeletes   int
	filterDeleteErr error
}

func newFakeTokenStore() *fakeTokenStore {
	return &fakeTokenStore{entries: map[TokenKey]*TokenEntry{}, served: map[TokenKey]TokenEntry{}}
}

func (f *fakeTokenStore) Find(_ context.Context, key *TokenKey) (*TokenEntry, error) {
	f.findCalls++
	e, ok := f.entries[*key]
	if !ok {
		return nil, errors.Wrap(errors.NotFound, "token not found")
	}
	f.served[*key] = *e
	cp := *e
	return &cp, nil
}

// UpdateWithOpts models a conditional write. A table.UpdateOption cannot be
// read back, so the fake applies the one condition this package writes —
// refreshGuard of the entry Find last returned for the key — whenever any
// option is passed; refreshGuardFilter's document is pinned separately. With
// no option the write is unconditional and a missing entry is NotFound, as
// for the real table.
func (f *fakeTokenStore) UpdateWithOpts(_ context.Context, key *TokenKey, entry *TokenEntry, opts ...table.UpdateOption) (bool, error) {
	stored, ok := f.entries[*key]
	if len(opts) == 0 {
		if !ok {
			return false, errors.Wrap(errors.NotFound, "token not found")
		}
	} else if read, served := f.served[*key]; !ok || !served || !holdsRefreshGuard(stored, &read) {
		return false, nil
	}
	f.updateCalls++
	cp := *entry
	f.entries[*key] = &cp
	return true, nil
}

// holdsRefreshGuard reports whether stored still holds the lastRefresh and
// state that refreshGuard(read) requires.
func holdsRefreshGuard(stored, read *TokenEntry) bool {
	return stored.LastRefresh == read.LastRefresh && stored.State == read.State
}

func (f *fakeTokenStore) Update(_ context.Context, key *TokenKey, entry *TokenEntry) error {
	f.updateCalls++
	cp := *entry
	f.entries[*key] = &cp
	return nil
}

func (f *fakeTokenStore) DeleteKey(_ context.Context, key *TokenKey) error {
	f.deleteCalls++
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if _, ok := f.entries[*key]; !ok {
		return errors.Wrap(errors.NotFound, "token not found")
	}
	delete(f.entries, *key)
	return nil
}

// Locate upserts an entry, satisfying the tokenWriter interface the callback
// handler uses. With it, one fakeTokenStore backs both the callback (which
// persists the freshly exchanged token) and the lifecycle API (GetToken /
// RefreshToken / RevokeToken) in the end-to-end flow test.
func (f *fakeTokenStore) Locate(ctx context.Context, key *TokenKey, entry *TokenEntry) error {
	return f.Update(ctx, key, entry)
}

func (f *fakeTokenStore) FindMany(_ context.Context, filter any, _, _ int32) ([]*TokenEntry, error) {
	f.lastFilter = filter
	want, byServer := "", false
	matchRef := func(string) bool { return true }
	if m, ok := filter.(bson.M); ok {
		if s, ok := m["_id.serverUrl"].(string); ok {
			want, byServer = s, true
		}
		switch v := m["_id.clientRef"].(type) {
		case string:
			// non-empty clientRef → plain equality
			matchRef = func(ref string) bool { return ref == v }
		case bson.M:
			// dynamic "" → $in:["",nil] matching absent-or-empty clientRef
			in, _ := v["$in"].(bson.A)
			matchRef = func(ref string) bool {
				for _, w := range in {
					if w == nil && ref == "" {
						return true
					}
					if s, ok := w.(string); ok && s == ref {
						return true
					}
				}
				return false
			}
		}
	}
	var out []*TokenEntry
	for k, e := range f.entries {
		if byServer && k.ServerURL != want {
			continue
		}
		if !matchRef(k.ClientRef) {
			continue
		}
		cp := *e
		out = append(out, &cp)
	}
	return out, nil
}

// DeleteByFilter removes every entry matching the {_id.serverUrl, _id.clientRef}
// equality filter the client-deletion cascade builds, returning the number
// deleted. It satisfies the tokenDeleter interface used by deleteClient; the
// matching mirrors FindMany's so the two stay consistent. The cascade only ever
// passes a non-empty clientRef as a plain string, so only string equality is
// modeled here.
func (f *fakeTokenStore) DeleteByFilter(_ context.Context, filter any) (int64, error) {
	f.filterDeletes++
	f.lastFilter = filter
	if f.filterDeleteErr != nil {
		return 0, f.filterDeleteErr
	}
	want, byServer := "", false
	matchRef := func(string) bool { return true }
	if m, ok := filter.(bson.M); ok {
		if s, ok := m["_id.serverUrl"].(string); ok {
			want, byServer = s, true
		}
		if v, ok := m["_id.clientRef"].(string); ok {
			matchRef = func(ref string) bool { return ref == v }
		}
	}
	var deleted int64
	for k := range f.entries {
		if byServer && k.ServerURL != want {
			continue
		}
		if !matchRef(k.ClientRef) {
			continue
		}
		delete(f.entries, k)
		deleted++
	}
	return deleted, nil
}

// jsonStatusResponse builds a JSON HTTP response with an explicit status code.
func jsonStatusResponse(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}
}

func testTokenKey() *TokenKey {
	return &TokenKey{ServerURL: "https://api.example.com", AccountID: "acct-1"}
}

// revServer returns a discovered server with token and revocation endpoints.
func revServer() *ServerEntry {
	return &ServerEntry{
		AuthorizationEndpoint: "https://as.example.com/authorize",
		TokenEndpoint:         "https://as.example.com/token",
		RevocationEndpoint:    "https://as.example.com/revoke",
	}
}

// --- GetToken / RefreshToken (lock-guarded) ---

func TestGetToken_HealthyReturnsAsIs(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "at", State: SessionActive, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	locks := &fakeLocker{}

	got, err := getToken(context.Background(), tokens, locks, failRefresh(t), "https://api.example.com/", "", "acct-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AccessToken != "at" {
		t.Errorf("AccessToken = %q", got.AccessToken)
	}
	if locks.acquired != 0 {
		t.Errorf("a healthy token must not acquire the refresh lock")
	}
}

func TestGetToken_NearExpiryRefreshes(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "old", RefreshToken: "rt", State: SessionActive,
		ExpiresAt: time.Now().Add(time.Minute).Unix(), // within RefreshThreshold
	}
	locks := &fakeLocker{}
	refreshed := &TokenEntry{AccessToken: "new", State: SessionActive, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) { return refreshed, nil }

	got, err := getToken(context.Background(), tokens, locks, refresh, "https://api.example.com", "", "acct-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AccessToken != "new" {
		t.Errorf("expected refreshed token, got %q", got.AccessToken)
	}
	if tokens.updateCalls != 1 || tokens.entries[*testTokenKey()].AccessToken != "new" {
		t.Errorf("refreshed token must be persisted")
	}
	if locks.lock == nil || !locks.lock.closed {
		t.Errorf("refresh lock must be acquired and released")
	}
}

func TestGetToken_NotFound(t *testing.T) {
	tokens := newFakeTokenStore()
	_, err := getToken(context.Background(), tokens, &fakeLocker{}, failRefresh(t), "https://api.example.com", "", "acct-1")
	if !errors.IsNotFound(err) {
		t.Fatalf("expected NotFound, got %v", err)
	}
}

func TestGetToken_RevokedReturnedAsIs(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		State: SessionRevoked, ExpiresAt: time.Now().Add(-time.Hour).Unix(),
	}
	locks := &fakeLocker{}

	got, err := getToken(context.Background(), tokens, locks, failRefresh(t), "https://api.example.com", "", "acct-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.State != SessionRevoked {
		t.Errorf("expected revoked token returned as-is, got %d", got.State)
	}
	if locks.acquired != 0 {
		t.Errorf("a revoked token must not be refreshed")
	}
}

// Tokens for the same (server, account) but different ClientRef values are
// stored and retrieved independently: the dynamic slot ("") and a static client
// ("tenant-a") must not collide.
func TestGetToken_ClientRefIsolation(t *testing.T) {
	tokens := newFakeTokenStore()
	hour := time.Now().Add(time.Hour).Unix()
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", AccountID: "user1"}] =
		&TokenEntry{AccessToken: "dynamic-tok", State: SessionActive, ExpiresAt: hour}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-a", AccountID: "user1"}] =
		&TokenEntry{AccessToken: "tenant-a-tok", State: SessionActive, ExpiresAt: hour}
	locks := &fakeLocker{}

	dyn, err := getToken(context.Background(), tokens, locks, failRefresh(t), "https://api.example.com", "", "user1")
	if err != nil {
		t.Fatalf("dynamic GetToken: %v", err)
	}
	if dyn.AccessToken != "dynamic-tok" {
		t.Errorf("dynamic token = %q, want dynamic-tok", dyn.AccessToken)
	}

	static, err := getToken(context.Background(), tokens, locks, failRefresh(t), "https://api.example.com", "tenant-a", "user1")
	if err != nil {
		t.Fatalf("tenant-a GetToken: %v", err)
	}
	if static.AccessToken != "tenant-a-tok" {
		t.Errorf("tenant-a token = %q, want tenant-a-tok", static.AccessToken)
	}
}

func TestRefreshToken_ForcesRefreshOnHealthyToken(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "old", State: SessionActive, ExpiresAt: time.Now().Add(time.Hour).Unix(), // healthy
	}
	locks := &fakeLocker{}
	called := false
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
		called = true
		return &TokenEntry{AccessToken: "new", State: SessionActive}, nil
	}

	got, err := forceRefresh(context.Background(), tokens, locks, refresh, "https://api.example.com", "", "acct-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("forced refresh must call refresh even for a healthy token")
	}
	if got.AccessToken != "new" || tokens.entries[*testTokenKey()].AccessToken != "new" {
		t.Errorf("forced refresh result must be returned and persisted")
	}
}

func TestLockedRefresh_PermanentRevokes(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{AccessToken: "old", RefreshToken: "rt", State: SessionActive}
	locks := &fakeLocker{}
	permanent := fmt.Errorf("server said no: %w", errPermanentRefresh)
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) { return nil, permanent }

	_, err := lockedRefresh(context.Background(), tokens, locks, refresh, testTokenKey(), true, 0)
	if !errors.Is(err, errPermanentRefresh) {
		t.Fatalf("expected permanent refresh error surfaced, got %v", err)
	}
	stored := tokens.entries[*testTokenKey()]
	if stored.State != SessionRevoked || stored.ErrorReason == "" {
		t.Errorf("permanent failure must persist revoked state with a reason, got %+v", stored)
	}
}

func TestLockedRefresh_TransientFailsAndKeepsToken(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{AccessToken: "old", RefreshToken: "rt", State: SessionActive}
	locks := &fakeLocker{}
	transient := errors.Wrap(errors.Unknown, "network blip")
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) { return nil, transient }

	_, err := lockedRefresh(context.Background(), tokens, locks, refresh, testTokenKey(), true, 0)
	if err == nil || errors.Is(err, errPermanentRefresh) {
		t.Fatalf("expected a transient (non-permanent) error, got %v", err)
	}
	stored := tokens.entries[*testTokenKey()]
	if stored.State != SessionFailed {
		t.Errorf("transient failure must mark state failed, got %d", stored.State)
	}
	if stored.AccessToken != "old" {
		t.Errorf("transient failure must keep the existing token, got %q", stored.AccessToken)
	}
}

func TestLockedRefresh_LockContention(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{State: SessionActive, RefreshToken: "rt"}
	locks := &fakeLocker{acquireErr: errors.Wrap(errors.AlreadyExists, "held")}

	_, err := lockedRefresh(context.Background(), tokens, locks, failRefresh(t), testTokenKey(), true, 0)
	if err == nil {
		t.Fatal("expected error when the refresh lock is contended")
	}
}

// Under the lock, a token another replica already refreshed (no longer near
// expiry) must not be refreshed again on the non-forced path.
func TestLockedRefresh_ConcurrentRereadSkips(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "fresh", State: SessionActive, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	locks := &fakeLocker{}

	got, err := lockedRefresh(context.Background(), tokens, locks, failRefresh(t), testTokenKey(), false, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AccessToken != "fresh" {
		t.Errorf("expected the already-fresh token, got %q", got.AccessToken)
	}
	if locks.lock == nil || !locks.lock.closed {
		t.Errorf("lock must still be acquired and released around the re-read")
	}
	if tokens.updateCalls != 0 {
		t.Errorf("no refresh/update should occur when the re-read is fresh")
	}
}

// A session revoked between the caller's initial read and the locked re-read
// must not be refreshed back to life — even on the forced path — so a
// still-accepted refresh token can't undo a local revocation.
func TestLockedRefresh_RevokedSkipsEvenWhenForced(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "old", RefreshToken: "rt", State: SessionRevoked,
	}
	locks := &fakeLocker{}

	got, err := lockedRefresh(context.Background(), tokens, locks, failRefresh(t), testTokenKey(), true, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.State != SessionRevoked {
		t.Errorf("revoked session must be returned as-is, got state %d", got.State)
	}
	if tokens.updateCalls != 0 {
		t.Errorf("revoked session must not be persisted/refreshed, got %d updates", tokens.updateCalls)
	}
}

// A RevokeToken that lands *during* the network-bound exchange (RevokeToken does
// not hold the refresh lock) must win: a successful refresh response arriving
// last must not resurrect the just-revoked session. The refresh callback here
// simulates that concurrent revoke by persisting SessionRevoked mid-exchange.
func TestLockedRefresh_RevokeDuringExchangeWins(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "old", RefreshToken: "rt", State: SessionActive,
		ExpiresAt: time.Now().Add(time.Minute).Unix(), // within RefreshThreshold
	}
	locks := &fakeLocker{}
	// Simulate a concurrent RevokeToken completing while the exchange is in
	// flight, then return a successful refresh as if the token endpoint accepted
	// the still-valid refresh token.
	refresh := func(_ context.Context, key *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
		revoked := &TokenEntry{AccessToken: "old", RefreshToken: "rt", State: SessionRevoked}
		if err := tokens.Update(context.Background(), key, revoked); err != nil {
			t.Fatalf("seed revoke: %v", err)
		}
		return &TokenEntry{AccessToken: "new", State: SessionActive, ExpiresAt: time.Now().Add(time.Hour).Unix()}, nil
	}

	got, err := lockedRefresh(context.Background(), tokens, locks, refresh, testTokenKey(), false, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.State != SessionRevoked {
		t.Errorf("revoke landing mid-exchange must win, got state %d", got.State)
	}
	if got.AccessToken != "old" {
		t.Errorf("refreshed token must be discarded, got %q", got.AccessToken)
	}
	if stored := tokens.entries[*testTokenKey()]; stored.State != SessionRevoked || stored.AccessToken != "old" {
		t.Errorf("store must retain the revoked entry, got state %d token %q", stored.State, stored.AccessToken)
	}
}

// A NoRefresh token must short-circuit lockedRefresh even on the forced path:
// ForceRefresh on a Shopify-style offline token (no expiry, no refresh token)
// must return the entry as-is, never invoke the exchange, and never drive a
// permanent-refresh revocation.
func TestLockedRefresh_NoRefreshShortCircuits(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{
		AccessToken: "offline-at", RefreshPolicy: RefreshPolicyNoRefresh, State: SessionActive,
	}
	locks := &fakeLocker{}

	got, err := lockedRefresh(context.Background(), tokens, locks, failRefresh(t), testTokenKey(), true, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AccessToken != "offline-at" || got.State != SessionActive {
		t.Errorf("NoRefresh token must be returned unchanged, got %+v", got)
	}
	if tokens.updateCalls != 0 {
		t.Errorf("NoRefresh token must not be persisted/refreshed, got %d updates", tokens.updateCalls)
	}
}

// --- conditional refresh writes ---

// newGrant is the entry a concurrent authorization callback stores for the
// test key while a refresh exchange is in flight: a different token with
// LastRefresh set to its own instant.
func newGrant() *TokenEntry {
	return &TokenEntry{
		AccessToken: "granted", RefreshToken: "rt-granted", State: SessionActive,
		ExpiresAt: time.Now().Add(time.Hour).Unix(), LastRefresh: time.Now().Unix(),
	}
}

// staleEntry is the entry read under the lock before the exchange: refreshed
// an hour ago and due for refresh.
func staleEntry() *TokenEntry {
	return &TokenEntry{
		AccessToken: "old", RefreshToken: "rt", State: SessionActive,
		ExpiresAt: time.Now().Add(time.Minute).Unix(), LastRefresh: time.Now().Add(-time.Hour).Unix(),
	}
}

// Each lockedRefresh write — the failure write (transient or permanent) and the
// success write — must not overwrite a grant stored during the exchange: the
// new grant survives unchanged and is returned without an error.
func TestLockedRefresh_NewGrantDuringExchangeSurvives(t *testing.T) {
	outcomes := map[string]func() (*TokenEntry, error){
		"transient failure": func() (*TokenEntry, error) { return nil, errors.Wrap(errors.Unknown, "network blip") },
		"permanent failure": func() (*TokenEntry, error) { return nil, fmt.Errorf("server said no: %w", errPermanentRefresh) },
		"success": func() (*TokenEntry, error) {
			return &TokenEntry{AccessToken: "refreshed-old", State: SessionActive, LastRefresh: time.Now().Unix()}, nil
		},
	}
	for name, outcome := range outcomes {
		t.Run(name, func(t *testing.T) {
			tokens := newFakeTokenStore()
			tokens.entries[*testTokenKey()] = staleEntry()
			grant := newGrant()
			refresh := func(_ context.Context, key *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
				cp := *grant
				tokens.entries[*key] = &cp // the callback's upsert, without the refresh lock
				return outcome()
			}

			got, err := lockedRefresh(context.Background(), tokens, &fakeLocker{}, refresh, testTokenKey(), true, 0)
			if err != nil {
				t.Fatalf("a write that missed must return the stored entry without an error, got %v", err)
			}
			if !reflect.DeepEqual(got, grant) {
				t.Errorf("returned %+v, want the new grant %+v", got, grant)
			}
			if stored := tokens.entries[*testTokenKey()]; !reflect.DeepEqual(stored, grant) {
				t.Errorf("the new grant must survive unchanged, stored %+v", stored)
			}
		})
	}
}

// Each lockedRefresh write must not re-create an entry deleted during the
// exchange; the re-read's NotFound is returned.
func TestLockedRefresh_DeletedDuringExchange(t *testing.T) {
	outcomes := map[string]func() (*TokenEntry, error){
		"transient failure": func() (*TokenEntry, error) { return nil, errors.Wrap(errors.Unknown, "network blip") },
		"permanent failure": func() (*TokenEntry, error) { return nil, fmt.Errorf("server said no: %w", errPermanentRefresh) },
		"success": func() (*TokenEntry, error) {
			return &TokenEntry{AccessToken: "refreshed-old", State: SessionActive, LastRefresh: time.Now().Unix()}, nil
		},
	}
	for name, outcome := range outcomes {
		t.Run(name, func(t *testing.T) {
			tokens := newFakeTokenStore()
			tokens.entries[*testTokenKey()] = staleEntry()
			refresh := func(_ context.Context, key *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
				delete(tokens.entries, *key)
				return outcome()
			}

			got, err := lockedRefresh(context.Background(), tokens, &fakeLocker{}, refresh, testTokenKey(), true, 0)
			if !errors.IsNotFound(err) {
				t.Fatalf("expected NotFound for an entry deleted during the exchange, got %v (entry %+v)", err, got)
			}
			if _, ok := tokens.entries[*testTokenKey()]; ok {
				t.Errorf("a deleted entry must not be re-created")
			}
		})
	}
}

// The failure write records the attempt, so a forced refresh with a minimum
// interval can hold back the next exchange.
func TestLockedRefresh_FailureRecordsAttempt(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = staleEntry()
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
		return nil, errors.Wrap(errors.Unknown, "network blip")
	}
	before := time.Now().Unix()

	if _, err := lockedRefresh(context.Background(), tokens, &fakeLocker{}, refresh, testTokenKey(), true, 0); err == nil {
		t.Fatal("expected the transient error")
	}
	stored := tokens.entries[*testTokenKey()]
	if stored.LastRefreshAttempt < before || stored.LastRefreshAttempt <= stored.LastRefresh {
		t.Errorf("failure must set LastRefreshAttempt after LastRefresh, got attempt %d lastRefresh %d",
			stored.LastRefreshAttempt, stored.LastRefresh)
	}
}

// refreshGuardFilter is the condition sent to the store: the read entry's
// lastRefresh and state, with a zero lastRefresh matched as absent or 0
// because it is stored with omitempty.
func TestRefreshGuardFilter(t *testing.T) {
	got := refreshGuardFilter(&TokenEntry{LastRefresh: 1700000000, State: SessionFailed})
	want := bson.M{"lastRefresh": int64(1700000000), "state": SessionFailed}
	if len(got) != len(want) || got["lastRefresh"] != want["lastRefresh"] || got["state"] != want["state"] {
		t.Errorf("guard = %v, want %v", got, want)
	}

	zero := refreshGuardFilter(&TokenEntry{State: SessionActive})
	in, ok := zero["lastRefresh"].(bson.M)
	if !ok {
		t.Fatalf("zero lastRefresh must be an $in condition, got %#v", zero["lastRefresh"])
	}
	vals, _ := in["$in"].(bson.A)
	if len(vals) != 2 || vals[0] != 0 || vals[1] != nil {
		t.Errorf("zero lastRefresh must match 0 or absent, got %#v", in)
	}
	if zero["state"] != SessionActive {
		t.Errorf("state = %v, want %v", zero["state"], SessionActive)
	}
}

// --- forced refresh minimum interval ---

// countingRefresh returns a refresh func that counts its calls and succeeds.
func countingRefresh(calls *int) refreshFunc {
	return func(_ context.Context, _ *TokenKey, e *TokenEntry) (*TokenEntry, error) {
		*calls++
		updated := *e
		updated.AccessToken = fmt.Sprintf("new-%d", *calls)
		updated.State = SessionActive
		updated.ErrorReason = ""
		updated.LastRefresh = time.Now().Unix()
		return &updated, nil
	}
}

func TestForceRefresh_MinIntervalAfterRefresh(t *testing.T) {
	tokens := newFakeTokenStore()
	entry := staleEntry()
	entry.LastRefresh = time.Now().Add(-10 * time.Second).Unix()
	tokens.entries[*testTokenKey()] = entry

	got, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, failRefresh(t),
		"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AccessToken != "old" {
		t.Errorf("within the interval of a refresh the stored token is returned, got %q", got.AccessToken)
	}
	if tokens.updateCalls != 0 {
		t.Errorf("nothing must be written, got %d updates", tokens.updateCalls)
	}
}

func TestForceRefresh_MinIntervalAfterFailedAttempt(t *testing.T) {
	tokens := newFakeTokenStore()
	entry := staleEntry() // LastRefresh an hour ago
	entry.State = SessionFailed
	entry.ErrorReason = "oauth: https://as.example.com/token rejected refresh (HTTP 400, invalid_grant): oauth: permanent refresh failure (re-authorization required)"
	entry.LastRefreshAttempt = time.Now().Add(-10 * time.Second).Unix()
	tokens.entries[*testTokenKey()] = entry

	_, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, failRefresh(t),
		"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
	if !errors.IsUnavailable(err) {
		t.Fatalf("expected Unavailable within the interval of a failed attempt, got %v", err)
	}
	msg := err.Error()
	for _, marker := range []string{"re-authorization required", oauthErrInvalidGrant, oauthErrInvalidClient} {
		if strings.Contains(msg, marker) {
			t.Errorf("message %q must not contain %q", msg, marker)
		}
	}
	if strings.Contains(msg, entry.ErrorReason) {
		t.Errorf("message %q must not repeat the stored ErrorReason", msg)
	}
	if tokens.updateCalls != 0 {
		t.Errorf("nothing must be written, got %d updates", tokens.updateCalls)
	}
}

func TestForceRefresh_MinIntervalElapsedExchanges(t *testing.T) {
	cases := map[string]func(*TokenEntry){
		"after a refresh": func(e *TokenEntry) { e.LastRefresh = time.Now().Add(-2 * time.Minute).Unix() },
		"after a failed attempt": func(e *TokenEntry) {
			e.State = SessionFailed
			e.LastRefreshAttempt = time.Now().Add(-2 * time.Minute).Unix()
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			tokens := newFakeTokenStore()
			entry := staleEntry()
			setup(entry)
			tokens.entries[*testTokenKey()] = entry
			calls := 0

			got, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, countingRefresh(&calls),
				"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if calls != 1 || got.AccessToken != "new-1" {
				t.Errorf("after the interval one exchange is made, got %d calls, token %q", calls, got.AccessToken)
			}
		})
	}
}

// Two forced calls made on the same stale view — each caller decided to refresh
// before taking the lock — make one exchange: the second sees the first's
// refresh under the lock.
func TestForceRefresh_MinIntervalTwoCallsOneExchange(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = staleEntry()
	calls := 0
	refresh := countingRefresh(&calls)

	for i := 0; i < 2; i++ {
		got, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, refresh,
			"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
		if err != nil {
			t.Fatalf("call %d: unexpected error: %v", i, err)
		}
		if got.AccessToken != "new-1" {
			t.Errorf("call %d: got %q, want the one refreshed token", i, got.AccessToken)
		}
	}
	if calls != 1 {
		t.Errorf("expected one exchange, got %d", calls)
	}
}

// A failed exchange in the same second as the last refresh still holds back
// the next forced exchange: the session is failed, whatever the timestamps.
func TestForceRefresh_MinIntervalFailureSameSecondAsRefresh(t *testing.T) {
	tokens := newFakeTokenStore()
	now := time.Now().Unix()
	entry := staleEntry()
	entry.State = SessionFailed
	entry.LastRefresh = now
	entry.LastRefreshAttempt = now
	tokens.entries[*testTokenKey()] = entry

	_, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, failRefresh(t),
		"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
	if !errors.IsUnavailable(err) {
		t.Fatalf("expected Unavailable for a failed session within the interval, got %v", err)
	}
}

// The interval is counted from the end of the stored second: an instant
// stamped as second 100 may have been as late as 100.999, so a one-second
// interval holds until 102 and not until 101.
func TestWithinInterval_CountsFromEndOfSecond(t *testing.T) {
	cases := []struct {
		now  time.Time
		want bool
	}{
		{time.Unix(101, 500*int64(time.Millisecond)), true},
		{time.Unix(101, 999*int64(time.Millisecond)), true},
		{time.Unix(102, 0), false},
		{time.Unix(102, 1), false},
	}
	for _, c := range cases {
		if got := withinInterval(100, c.now, time.Second); got != c.want {
			t.Errorf("withinInterval(100, %s, 1s) = %v, want %v", c.now.Format("05.000"), got, c.want)
		}
	}
}

// A new grant stored in the same second as a failed attempt is returned, not
// held back: the grant makes the session active.
func TestForceRefresh_MinIntervalNewGrantSameSecond(t *testing.T) {
	tokens := newFakeTokenStore()
	now := time.Now().Unix()
	grant := newGrant()
	grant.LastRefresh = now
	grant.LastRefreshAttempt = now // left in place by the callback's $set
	tokens.entries[*testTokenKey()] = grant

	got, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, failRefresh(t),
		"https://api.example.com", "", "acct-1", WithMinInterval(time.Minute))
	if err != nil {
		t.Fatalf("a new grant must not be held back, got %v", err)
	}
	if got.AccessToken != "granted" {
		t.Errorf("expected the new grant, got %q", got.AccessToken)
	}
}

// WithMinInterval(d) with d <= 0 behaves as no option: a recent refresh and a
// recent failed attempt do not hold back the exchange. The attempt is stamped
// ahead of this clock, as by a replica whose clock runs ahead, so a negative d
// would hold it back if it were applied.
func TestForceRefresh_MinIntervalNonPositiveIsNoOption(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Minute} {
		t.Run(d.String(), func(t *testing.T) {
			tokens := newFakeTokenStore()
			entry := staleEntry()
			now := time.Now().Unix()
			entry.LastRefresh = now - 1
			entry.LastRefreshAttempt = now + 120
			entry.State = SessionFailed
			tokens.entries[*testTokenKey()] = entry
			calls := 0

			if _, err := forceRefresh(context.Background(), tokens, &fakeLocker{}, countingRefresh(&calls),
				"https://api.example.com", "", "acct-1", WithMinInterval(d)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if calls != 1 {
				t.Errorf("expected one exchange, got %d", calls)
			}
		})
	}
}

// --- refresh exchange + error classification ---

func TestRefreshTokenExchange_Success(t *testing.T) {
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc"}

	var sentForm url.Values
	do := func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return jsonResponse(tokenResp), nil
	}

	prev := &TokenEntry{AccessToken: "old", RefreshToken: "rt-old", Scopes: []string{"read", "write"}, State: SessionFailed}
	got, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// request shape (RFC 6749 §6)
	if sentForm.Get("grant_type") != grantTypeRefreshToken {
		t.Errorf("grant_type = %q", sentForm.Get("grant_type"))
	}
	if sentForm.Get("refresh_token") != "rt-old" {
		t.Errorf("refresh_token = %q", sentForm.Get("refresh_token"))
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	// scope is intentionally omitted on refresh (RFC 6749 §6: omitted => keep the
	// originally granted scope) to avoid servers that reject an explicit scope.
	if sentForm.Has("scope") {
		t.Errorf("scope must not be sent on refresh, got %q", sentForm.Get("scope"))
	}

	// refreshed token
	if got.AccessToken != "at-123" {
		t.Errorf("AccessToken = %q", got.AccessToken)
	}
	if got.RefreshToken != "rt-456" {
		t.Errorf("RefreshToken should update from the response, got %q", got.RefreshToken)
	}
	if got.State != SessionActive {
		t.Errorf("State = %d, want active", got.State)
	}
	if got.ErrorReason != "" {
		t.Errorf("ErrorReason should clear on success, got %q", got.ErrorReason)
	}
	if got.ExpiresAt == 0 || got.LastRefresh == 0 {
		t.Errorf("ExpiresAt/LastRefresh must be set: %+v", got)
	}
}

// attachClientAuth is the single chokepoint for token-endpoint client
// authentication: a confidential client with a non-empty secret sends
// client_secret_post; a public client — or a confidential client whose secret is
// empty — sends client_id only.
func TestAttachClientAuth(t *testing.T) {
	cases := []struct {
		name       string
		client     *ClientEntry
		wantSecret string // "" means client_secret must be absent
	}{
		{
			name:       "confidential with secret sends client_secret",
			client:     &ClientEntry{ClientID: "client-abc", ClientSecret: "s3cret", ClientType: ClientTypeConfidential},
			wantSecret: "s3cret",
		},
		{
			name:       "public sends client_id only",
			client:     &ClientEntry{ClientID: "client-abc", ClientType: ClientTypePublic},
			wantSecret: "",
		},
		{
			name:       "confidential with empty secret sends no client_secret",
			client:     &ClientEntry{ClientID: "client-abc", ClientType: ClientTypeConfidential},
			wantSecret: "",
		},
		{
			name:       "public ignores a stray secret",
			client:     &ClientEntry{ClientID: "client-abc", ClientSecret: "leftover", ClientType: ClientTypePublic},
			wantSecret: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{}
			attachClientAuth(form, tc.client)
			if form.Get("client_id") != "client-abc" {
				t.Errorf("client_id = %q, want client-abc", form.Get("client_id"))
			}
			if tc.wantSecret == "" {
				if form.Has("client_secret") {
					t.Errorf("client_secret must be absent, got %q", form.Get("client_secret"))
				}
			} else if form.Get("client_secret") != tc.wantSecret {
				t.Errorf("client_secret = %q, want %q", form.Get("client_secret"), tc.wantSecret)
			}
		})
	}
}

// A confidential client must present client_secret on the refresh exchange.
func TestRefreshTokenExchange_ConfidentialSendsSecret(t *testing.T) {
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{
		ClientID: "client-abc", ClientSecret: "s3cret", ClientType: ClientTypeConfidential,
	}

	var sentForm url.Values
	do := func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return jsonResponse(tokenResp), nil
	}

	prev := &TokenEntry{AccessToken: "old", RefreshToken: "rt-old", State: SessionActive}
	if _, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	if sentForm.Get("client_secret") != "s3cret" {
		t.Errorf("confidential refresh must send client_secret, got %q", sentForm.Get("client_secret"))
	}
}

// A public client must not present client_secret on the refresh exchange.
func TestRefreshTokenExchange_PublicNoSecret(t *testing.T) {
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc", ClientType: ClientTypePublic}

	var sentForm url.Values
	do := func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return jsonResponse(tokenResp), nil
	}

	prev := &TokenEntry{AccessToken: "old", RefreshToken: "rt-old", State: SessionActive}
	if _, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	if sentForm.Has("client_secret") {
		t.Errorf("public refresh must not send client_secret, got %q", sentForm.Get("client_secret"))
	}
}

// A refresh response that omits refresh_token must retain the prior one.
func TestRefreshTokenExchange_KeepsPriorRefreshToken(t *testing.T) {
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc"}

	do := func(_ *http.Request) (*http.Response, error) {
		return jsonResponse(`{"access_token":"at-new","token_type":"Bearer","expires_in":3600}`), nil
	}
	prev := &TokenEntry{AccessToken: "old", RefreshToken: "rt-keep", State: SessionActive}
	got, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.RefreshToken != "rt-keep" {
		t.Errorf("expected prior refresh token retained, got %q", got.RefreshToken)
	}
}

// A refresh response that omits expires_in must reset ExpiresAt (unknown =
// non-expiring), not inherit the prior token's now-stale expiry — which would
// make the refreshed token look already-expired and drive a tight re-refresh
// loop.
func TestRefreshTokenExchange_MissingExpiresInResetsExpiry(t *testing.T) {
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc"}

	do := func(_ *http.Request) (*http.Response, error) {
		// no expires_in in the response
		return jsonResponse(`{"access_token":"at-new","token_type":"Bearer"}`), nil
	}
	stalePast := time.Now().Add(-time.Hour).Unix()
	prev := &TokenEntry{AccessToken: "old", RefreshToken: "rt", State: SessionActive, ExpiresAt: stalePast}

	got, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ExpiresAt != 0 {
		t.Errorf("ExpiresAt must reset to 0 when expires_in is absent, got %d (stale prior was %d)", got.ExpiresAt, stalePast)
	}
	if tokenNeedsRefresh(got, time.Now()) {
		t.Error("a refreshed token with unknown expiry must not be immediately due for refresh")
	}
}

func TestRefreshTokenExchange_NoRefreshTokenIsPermanent(t *testing.T) {
	servers := newFakeServerCache()
	clients := newFakeClientStore()
	do := func(req *http.Request) (*http.Response, error) {
		t.Fatalf("must not call the network without a refresh token: %s", req.URL)
		return nil, nil
	}
	prev := &TokenEntry{AccessToken: "old", State: SessionActive} // no RefreshToken
	_, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil)
	if !errors.Is(err, errPermanentRefresh) {
		t.Fatalf("a missing refresh token must be a permanent failure, got %v", err)
	}
}

// A NoRefresh entry must short-circuit the exchange: it returns the entry as-is
// with no error and never touches the network. Regression test for Shopify-style
// offline tokens (no expiry, no refresh token) being wrongly revoked.
func TestRefreshTokenExchange_NoRefreshPolicyReturnsEntry(t *testing.T) {
	servers := newFakeServerCache()
	clients := newFakeClientStore()
	do := func(req *http.Request) (*http.Response, error) {
		t.Fatalf("a NoRefresh token must not hit the network: %s", req.URL)
		return nil, nil
	}
	entry := &TokenEntry{AccessToken: "offline-at", RefreshPolicy: RefreshPolicyNoRefresh, State: SessionActive}
	got, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), entry, nil)
	if err != nil {
		t.Fatalf("NoRefresh must not be an error, got %v", err)
	}
	if got != entry {
		t.Errorf("NoRefresh must return the entry unchanged")
	}
}

// A Refreshable entry whose refresh token is empty is a genuine permanent
// failure: the policy promised refreshability but the token is gone, so only a
// fresh authorization can restore the session.
func TestRefreshTokenExchange_RefreshableEmptyTokenIsPermanent(t *testing.T) {
	servers := newFakeServerCache()
	clients := newFakeClientStore()
	do := func(req *http.Request) (*http.Response, error) {
		t.Fatalf("must not call the network without a refresh token: %s", req.URL)
		return nil, nil
	}
	entry := &TokenEntry{AccessToken: "old", RefreshPolicy: RefreshPolicyRefreshable, State: SessionActive} // no RefreshToken
	_, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), entry, nil)
	if !errors.Is(err, errPermanentRefresh) {
		t.Fatalf("Refreshable + empty token must be permanent, got %v", err)
	}
}

// refreshedTokenEntry must capture refresh capability without ever downgrading
// it: a response carrying a refresh token sets Refreshable; one that omits it
// keeps the prior policy (RFC 6749 §6 — the existing refresh token stays valid).
func TestRefreshedTokenEntry_RefreshPolicy(t *testing.T) {
	// omitted refresh_token must NOT downgrade a Refreshable entry
	prev := &TokenEntry{
		AccessToken: "old", RefreshToken: "rt-keep",
		RefreshPolicy: RefreshPolicyRefreshable, State: SessionActive,
	}
	kept := refreshedTokenEntry(prev, &tokenResponse{AccessToken: "at-new"}, time.Now())
	if kept.RefreshPolicy != RefreshPolicyRefreshable {
		t.Errorf("RefreshPolicy = %d, want Refreshable retained on omitted refresh_token", kept.RefreshPolicy)
	}
	if kept.RefreshToken != "rt-keep" {
		t.Errorf("prior refresh token must be retained, got %q", kept.RefreshToken)
	}

	// a response carrying a refresh_token sets Refreshable explicitly
	got := refreshedTokenEntry(&TokenEntry{State: SessionActive}, &tokenResponse{AccessToken: "at", RefreshToken: "rt-new"}, time.Now())
	if got.RefreshPolicy != RefreshPolicyRefreshable {
		t.Errorf("RefreshPolicy = %d, want Refreshable when the response carries a refresh token", got.RefreshPolicy)
	}
}

func TestRefreshTokenExchange_InvalidGrantIsPermanent(t *testing.T) {
	assertRefreshClassification(t, http.StatusBadRequest, `{"error":"invalid_grant"}`, true)
}

func TestRefreshTokenExchange_InvalidClientIsPermanent(t *testing.T) {
	assertRefreshClassification(t, http.StatusUnauthorized, `{"error":"invalid_client","error_description":"bad client"}`, true)
}

func TestRefreshTokenExchange_TemporaryIsTransient(t *testing.T) {
	assertRefreshClassification(t, http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`, false)
}

func TestRefreshTokenExchange_ServerErrorIsTransient(t *testing.T) {
	assertRefreshClassification(t, http.StatusInternalServerError, ``, false)
}

// assertRefreshClassification drives refreshTokenExchange against a token
// endpoint that returns the given status/body and asserts whether the resulting
// error is classified permanent (errPermanentRefresh) or transient.
func assertRefreshClassification(t *testing.T, status int, body string, wantPermanent bool) {
	t.Helper()
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc"}
	do := func(_ *http.Request) (*http.Response, error) { return jsonStatusResponse(status, body), nil }

	prev := &TokenEntry{RefreshToken: "rt", State: SessionActive}
	_, err := refreshTokenExchange(context.Background(), do, servers, clients, testTokenKey(), prev, nil)
	if err == nil {
		t.Fatalf("expected an error for HTTP %d", status)
	}
	if got := errors.Is(err, errPermanentRefresh); got != wantPermanent {
		t.Errorf("permanent=%v for HTTP %d (%q), want %v (err=%v)", got, status, body, wantPermanent, err)
	}
}

// --- revoke ---

func TestRevokeToken_Success(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{AccessToken: "at", RefreshToken: "rt", State: SessionActive}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc"}

	var sentForm url.Values
	var sawURL string
	do := func(req *http.Request) (*http.Response, error) {
		sawURL = req.URL.String()
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return statusResponse(http.StatusOK), nil
	}

	if err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sawURL != "https://as.example.com/revoke" {
		t.Errorf("revocation posted to %q", sawURL)
	}
	if sentForm.Get("token") != "rt" || sentForm.Get("token_type_hint") != tokenTypeHintRefresh {
		t.Errorf("expected refresh token revoked, form=%v", sentForm)
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	if tokens.entries[*testTokenKey()].State != SessionRevoked {
		t.Errorf("token must be marked revoked locally")
	}
}

// A confidential client must present client_secret on the revocation request.
func TestRevokeToken_ConfidentialSendsSecret(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{AccessToken: "at", RefreshToken: "rt", State: SessionActive}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{
		ClientID: "client-abc", ClientSecret: "s3cret", ClientType: ClientTypeConfidential,
	}

	var sentForm url.Values
	do := func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return statusResponse(http.StatusOK), nil
	}

	if err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	if sentForm.Get("client_secret") != "s3cret" {
		t.Errorf("confidential revocation must send client_secret, got %q", sentForm.Get("client_secret"))
	}
}

// A public client must not present client_secret on the revocation request.
func TestRevokeToken_PublicNoSecret(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{AccessToken: "at", RefreshToken: "rt", State: SessionActive}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	clients.entries["https://api.example.com"] = &ClientEntry{ClientID: "client-abc", ClientType: ClientTypePublic}

	var sentForm url.Values
	do := func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		sentForm, _ = url.ParseQuery(string(body))
		return statusResponse(http.StatusOK), nil
	}

	if err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sentForm.Get("client_id") != "client-abc" {
		t.Errorf("client_id = %q", sentForm.Get("client_id"))
	}
	if sentForm.Has("client_secret") {
		t.Errorf("public revocation must not send client_secret, got %q", sentForm.Get("client_secret"))
	}
}

// An already-revoked session is a no-op: no server call and no persistence
// round-trip.
func TestRevokeToken_AlreadyRevokedIsNoOp(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{RefreshToken: "rt", State: SessionRevoked}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	do := func(_ *http.Request) (*http.Response, error) {
		t.Fatal("already-revoked session must not call the server")
		return nil, nil
	}

	if err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tokens.updateCalls != 0 {
		t.Errorf("already-revoked session must not persist, got %d updates", tokens.updateCalls)
	}
}

// A failing server call must still mark the token revoked locally and surface
// the server error.
func TestRevokeToken_ServerFailureStillRevokesLocally(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{RefreshToken: "rt", State: SessionActive}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = revServer()
	clients := newFakeClientStore()
	do := func(_ *http.Request) (*http.Response, error) {
		return statusResponse(http.StatusInternalServerError), nil
	}

	err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1")
	if err == nil {
		t.Fatal("expected the server error to be surfaced")
	}
	stored := tokens.entries[*testTokenKey()]
	if stored.State != SessionRevoked || stored.ErrorReason == "" {
		t.Errorf("token must be revoked locally with the server error recorded, got %+v", stored)
	}
}

func TestRevokeToken_NoRevocationEndpoint(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{RefreshToken: "rt", State: SessionActive}
	servers := newFakeServerCache()
	servers.entries["https://api.example.com"] = authServer() // no revocation endpoint
	clients := newFakeClientStore()
	do := func(req *http.Request) (*http.Response, error) {
		t.Fatalf("must not call the network without a revocation endpoint: %s", req.URL)
		return nil, nil
	}

	err := revokeToken(context.Background(), tokens, do, servers, clients, "https://api.example.com", "", "acct-1")
	if err == nil {
		t.Fatal("expected an error when no revocation endpoint is advertised")
	}
	if tokens.entries[*testTokenKey()].State != SessionRevoked {
		t.Errorf("token must still be revoked locally")
	}
}

func TestRevokeToken_NotFound(t *testing.T) {
	tokens := newFakeTokenStore()
	do := func(_ *http.Request) (*http.Response, error) { return statusResponse(http.StatusOK), nil }
	err := revokeToken(context.Background(), tokens, do, newFakeServerCache(), newFakeClientStore(), "https://api.example.com", "", "acct-1")
	if !errors.IsNotFound(err) {
		t.Fatalf("expected NotFound for a missing token, got %v", err)
	}
}

// --- delete / session state / list ---

func TestDeleteToken_IdempotentAndRemoves(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{State: SessionActive}

	if err := deleteToken(context.Background(), tokens, "https://api.example.com", "", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := tokens.entries[*testTokenKey()]; ok {
		t.Error("token must be removed")
	}
	// deleting again is not an error (idempotent)
	if err := deleteToken(context.Background(), tokens, "https://api.example.com", "", "acct-1"); err != nil {
		t.Errorf("delete of a missing token must be idempotent, got %v", err)
	}
}

func TestGetSessionState(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[*testTokenKey()] = &TokenEntry{State: SessionFailed}

	st, err := getSessionState(context.Background(), tokens, "https://api.example.com", "", "acct-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if st != SessionFailed {
		t.Errorf("state = %d, want %d", st, SessionFailed)
	}

	if _, err := getSessionState(context.Background(), tokens, "https://api.example.com", "", "missing"); !errors.IsNotFound(err) {
		t.Errorf("expected NotFound for missing token, got %v", err)
	}
}

func TestListTokens_AllAndByServer(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", AccountID: "a"}] = &TokenEntry{AccessToken: "1"}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", AccountID: "b"}] = &TokenEntry{AccessToken: "2"}
	tokens.entries[TokenKey{ServerURL: "https://other.example.com", AccountID: "c"}] = &TokenEntry{AccessToken: "3"}

	all, err := listTokens(context.Background(), tokens, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(all) != 3 {
		t.Errorf("expected all 3 tokens, got %d", len(all))
	}
	if tokens.lastFilter == nil {
		t.Error("expected a filter to be passed")
	}

	byServer, err := listTokens(context.Background(), tokens, "https://api.example.com/", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(byServer) != 2 {
		t.Errorf("expected 2 tokens for the server, got %d", len(byServer))
	}
	if m, ok := tokens.lastFilter.(bson.M); !ok || m["_id.serverUrl"] != "https://api.example.com" {
		t.Errorf("expected a normalized server filter, got %v", tokens.lastFilter)
	}
}

func TestTokenKeyFor_Validation(t *testing.T) {
	if _, err := tokenKeyFor("", "", "acct"); !errors.IsInvalidArgument(err) {
		t.Errorf("empty serverURL: expected InvalidArgument, got %v", err)
	}
	if _, err := tokenKeyFor("https://api.example.com", "", "  "); !errors.IsInvalidArgument(err) {
		t.Errorf("blank accountID: expected InvalidArgument, got %v", err)
	}
	key, err := tokenKeyFor("https://api.example.com/", "", "acct")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key.ServerURL != "https://api.example.com" {
		t.Errorf("serverURL not normalized: %q", key.ServerURL)
	}
}

// tokenKeyFor must carry a non-empty clientRef through into the key.
func TestTokenKeyFor_ClientRef(t *testing.T) {
	key, err := tokenKeyFor("https://api.example.com", "tenant-a", "acct")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key.ClientRef != "tenant-a" {
		t.Errorf("ClientRef = %q, want tenant-a", key.ClientRef)
	}
}

// A forced refresh on a token stored under a non-empty ClientRef must acquire
// the refresh lock under a key that carries that same ClientRef, so static and
// dynamic refreshes for one (server, account) do not serialize on each other.
func TestForceRefresh_LockKeyCarriesClientRef(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-a", AccountID: "acct-1"}] =
		&TokenEntry{AccessToken: "old", RefreshToken: "rt", State: SessionActive}
	locks := &fakeLocker{}
	refresh := func(_ context.Context, _ *TokenKey, _ *TokenEntry) (*TokenEntry, error) {
		return &TokenEntry{AccessToken: "new", State: SessionActive}, nil
	}

	if _, err := forceRefresh(context.Background(), tokens, locks, refresh, "https://api.example.com", "tenant-a", "acct-1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if locks.lastKey == nil {
		t.Fatal("expected the refresh lock to be acquired")
	}
	if locks.lastKey.ClientRef != "tenant-a" {
		t.Errorf("lock key ClientRef = %q, want tenant-a", locks.lastKey.ClientRef)
	}
	if locks.lastKey.ServerURL != "https://api.example.com" || locks.lastKey.AccountID != "acct-1" {
		t.Errorf("lock key = %+v, want server/account preserved", locks.lastKey)
	}
}

// Revoke, session-state, and delete must all operate on the ClientRef-scoped key
// and leave a same-(server,account) token under a different ClientRef untouched.
func TestTokenLifecycle_WithClientRef(t *testing.T) {
	tokens := newFakeTokenStore()
	refKey := TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-a", AccountID: "acct-1"}
	dynKey := TokenKey{ServerURL: "https://api.example.com", AccountID: "acct-1"}
	tokens.entries[refKey] = &TokenEntry{AccessToken: "ref-at", State: SessionActive}
	tokens.entries[dynKey] = &TokenEntry{AccessToken: "dyn-at", State: SessionActive}
	do := func(_ *http.Request) (*http.Response, error) { return jsonStatusResponse(http.StatusOK, "{}"), nil }

	if err := revokeToken(context.Background(), tokens, do, newFakeServerCache(), newFakeClientStore(), "https://api.example.com", "tenant-a", "acct-1"); err != nil {
		// No revocation endpoint advertised → server error surfaced, but local
		// state must still transition. That is asserted below; tolerate the error.
		_ = err
	}
	if tokens.entries[refKey].State != SessionRevoked {
		t.Errorf("tenant-a token state = %d, want revoked", tokens.entries[refKey].State)
	}
	if tokens.entries[dynKey].State != SessionActive {
		t.Errorf("dynamic token must be untouched, state = %d", tokens.entries[dynKey].State)
	}

	st, err := getSessionState(context.Background(), tokens, "https://api.example.com", "tenant-a", "acct-1")
	if err != nil {
		t.Fatalf("session state: %v", err)
	}
	if st != SessionRevoked {
		t.Errorf("session state = %d, want revoked", st)
	}

	if err := deleteToken(context.Background(), tokens, "https://api.example.com", "tenant-a", "acct-1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := tokens.entries[refKey]; ok {
		t.Error("tenant-a token must be deleted")
	}
	if _, ok := tokens.entries[dynKey]; !ok {
		t.Error("dynamic token must survive deletion of the tenant-a token")
	}
}

// ListTokens is scoped to a single ClientRef: it returns only tokens for that
// ref, not the dynamic slot or other refs on the same server.
func TestListTokens_ByClientRef(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", AccountID: "a"}] = &TokenEntry{AccessToken: "dyn"}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-a", AccountID: "b"}] = &TokenEntry{AccessToken: "ta"}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-b", AccountID: "c"}] = &TokenEntry{AccessToken: "tb"}

	list, err := listTokens(context.Background(), tokens, "https://api.example.com", "tenant-a")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(list) != 1 || list[0].AccessToken != "ta" {
		t.Errorf("ListTokens(tenant-a) = %+v, want only the tenant-a token", list)
	}
	if m, ok := tokens.lastFilter.(bson.M); !ok || m["_id.clientRef"] != "tenant-a" {
		t.Errorf("expected a clientRef filter, got %v", tokens.lastFilter)
	}
}

// ListTokens("") lists only dynamic tokens. Dynamic documents omit clientRef
// entirely (omitempty), so the filter must match absent-or-empty via
// $in:["",nil] — a naive {"_id.clientRef": ""} would miss them in MongoDB.
func TestListTokens_DynamicMatchesAbsentOrEmpty(t *testing.T) {
	tokens := newFakeTokenStore()
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", AccountID: "a"}] = &TokenEntry{AccessToken: "dyn"}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-a", AccountID: "b"}] = &TokenEntry{AccessToken: "ta"}
	tokens.entries[TokenKey{ServerURL: "https://api.example.com", ClientRef: "tenant-b", AccountID: "c"}] = &TokenEntry{AccessToken: "tb"}

	list, err := listTokens(context.Background(), tokens, "https://api.example.com", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(list) != 1 || list[0].AccessToken != "dyn" {
		t.Errorf("ListTokens(\"\") = %+v, want only the dynamic token", list)
	}
	m, ok := tokens.lastFilter.(bson.M)
	if !ok {
		t.Fatalf("expected a bson.M filter, got %T", tokens.lastFilter)
	}
	// The dynamic clientRef filter must be an absent-or-empty match, not a naive
	// equality (which would skip documents that omit the field entirely).
	sub, ok := m["_id.clientRef"].(bson.M)
	if !ok {
		t.Fatalf("dynamic clientRef filter must be a sub-document ($in), got %T: %v", m["_id.clientRef"], m["_id.clientRef"])
	}
	in, ok := sub["$in"].(bson.A)
	if !ok || len(in) != 2 {
		t.Errorf("expected $in:[\"\",nil], got %v", sub)
	}
}
