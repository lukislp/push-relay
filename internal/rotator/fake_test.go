package rotator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

var errFake = errors.New("fake: injected failure")

// world is one fake of everything a run touches: the key store in two regions, the
// edge user's access keys, the edge's deployed versions and its public behaviour. The
// edge works exactly when the key of its deployed version exists and is active, as
// the real one does.
type world struct {
	mu  sync.Mutex
	now time.Time

	regions []string
	store   map[string]map[string][]byte // region -> "type/kid" -> value

	keys    []rotation.EdgeKey
	secrets map[string][]byte
	serial  int

	versions map[string]string // version -> key id the version signs with
	current  string
	nextVer  int

	// Behaviour switches.
	failPut        map[string]bool // region -> PutKey fails
	failDelete     map[string]bool // region -> DeleteKey fails
	putSecretFails bool
	// putSecretSilent: the secret call succeeds but the edge keeps serving the old
	// version (an edge that never picks it up).
	putSecretSilent bool
	proveFails      bool
	proveForbidden  int // the first n proofs are refused, then they pass
	redeployFails   bool
	// secretsUnversioned: a redeploy of an older version keeps the newest secret.
	secretsUnversioned bool
	probeFails         bool
	challengeKid       string // when set, the edge issues this kid instead of the real one
	edgeDown           bool
	lastUsed           map[string]time.Time
	createFails        bool
	setActiveFails     bool
	tokenInactive      bool
	tokenExpires       time.Time // zero: the token has no end date
	versionFails       bool
	// Secret names on the edge.
	combinedSecret bool
	legacySecrets  bool
	legacyFails    bool
	// The run lock.
	lockHeld      bool
	lockSince     time.Time
	lockHolder    string
	takeAmbiguous bool
	takes         int
	// ctxAware: calls fail on a cancelled context, as real network calls do.
	ctxAware bool
	// onProve runs once, outside the world's mutex, when the first direct proof is made:
	// the moment a run sits between creating its key and swapping it in.
	onProve func()
	// onPut runs once, outside the mutex, before the credential is stored.
	onPut func()
	// afterPutKey runs once, with the mutex held, after the first relay key copy is
	// written: the moment a run sits between the regions of one kid.
	afterPutKey func()
	// onSecrets runs, with the mutex held, on every read of the edge's secrets, with the
	// number of the call: a way to change the deployment between the plan and the act.
	onSecrets    func(call int)
	secretsCalls int

	calls  []string
	writes int
}

// ctxErr is the failure of a context-aware call.
func (w *world) ctxErr(ctx context.Context) error {
	if w.ctxAware && ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

const (
	r1 = "eu-central-1"
	r2 = "eu-west-1"
)

func newWorld(now time.Time) *world {
	w := &world{
		now:        now,
		regions:    []string{r1, r2},
		store:      map[string]map[string][]byte{r1: {}, r2: {}},
		secrets:    map[string][]byte{},
		versions:   map[string]string{},
		failPut:    map[string]bool{},
		failDelete: map[string]bool{},
		lastUsed:   map[string]time.Time{},
	}
	return w
}

func (w *world) log(format string, a ...any) { w.calls = append(w.calls, fmt.Sprintf(format, a...)) }

// addKid puts a kid in the given regions (both when none are named).
func (w *world) addKid(t rotation.KeyType, kid string, regions ...string) {
	if len(regions) == 0 {
		regions = w.regions
	}
	for _, r := range regions {
		w.store[r][string(t)+"/"+kid] = []byte("x")
	}
}

func (w *world) kids(region string, t rotation.KeyType) []string {
	var out []string
	for name := range w.store[region] {
		if typ, kid, _ := strings.Cut(name, "/"); typ == string(t) {
			out = append(out, kid)
		}
	}
	sort.Strings(out)
	return out
}

// addKey adds an access key and, when deploy is set, a version that signs with it.
func (w *world) addKey(active bool, created time.Time, deploy bool) string {
	w.serial++
	id := fmt.Sprintf("AKIDEXAMPLE%07d", w.serial)
	w.keys = append(w.keys, rotation.EdgeKey{ID: id, Fingerprint: rotation.Fingerprint(id), Active: active, Created: created})
	w.secrets[id] = []byte(fmt.Sprintf("secret-%d-abcdefghijklmnopqrstuvwxyz", w.serial))
	if deploy {
		w.deploy(id)
	}
	return id
}

func (w *world) deploy(id string) {
	w.nextVer++
	v := fmt.Sprintf("00000000-0000-0000-0000-%012d", w.nextVer)
	w.versions[v] = id
	w.current = v
}

func (w *world) key(id string) (*rotation.EdgeKey, bool) {
	for i := range w.keys {
		if w.keys[i].ID == id {
			return &w.keys[i], true
		}
	}
	return nil, false
}

// edgeWorks: the deployed version's key exists and is active.
func (w *world) edgeWorks() bool {
	k, ok := w.key(w.versions[w.current])
	return ok && k.Active && !w.edgeDown
}

// --- Clock ---

func (w *world) Now() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) Sleep(ctx context.Context, d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
	return ctx.Err()
}

// --- KeyMetadata and KeyWriter ---

func (w *world) Kids(_ context.Context, region string, t rotation.KeyType) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.kids(region, t), nil
}

func (w *world) PutKey(ctx context.Context, region string, t rotation.KeyType, kid string, value []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("PutKey %s %s %s", region, t, kid)
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	if w.failPut[region] {
		return errFake
	}
	name := string(t) + "/" + kid
	if _, exists := w.store[region][name]; exists {
		return rotationports.ErrKeyExists
	}
	w.writes++
	w.store[region][name] = append([]byte(nil), value...)
	if hook := w.afterPutKey; hook != nil {
		w.afterPutKey = nil
		hook()
	}
	return nil
}

func (w *world) DeleteKey(ctx context.Context, region string, t rotation.KeyType, kid string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("DeleteKey %s %s %s", region, t, kid)
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	if w.failDelete[region] {
		return errFake
	}
	w.writes++
	delete(w.store[region], string(t)+"/"+kid)
	return nil
}

// --- AccessKeys and AccessKeyWriter ---

func (w *world) List(context.Context) ([]rotation.EdgeKey, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]rotation.EdgeKey(nil), w.keys...), nil
}

func (w *world) LastUsed(_ context.Context, id string) (time.Time, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	at, ok := w.lastUsed[id]
	return at, ok, nil
}

func (w *world) Create(context.Context) (rotationports.NewKey, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("Create")
	if w.createFails {
		return rotationports.NewKey{}, errFake
	}
	if len(w.keys) >= 2 {
		return rotationports.NewKey{}, errors.New("fake: LimitExceeded")
	}
	w.writes++
	id := w.addKey(true, w.now, false)
	k, _ := w.key(id)
	return rotationports.NewKey{ID: id, Secret: append([]byte(nil), w.secrets[id]...), Created: k.Created}, nil
}

func (w *world) SetActive(_ context.Context, id string, active bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("SetActive %s %v", rotation.Fingerprint(id), active)
	if w.setActiveFails && !active {
		return errFake
	}
	k, ok := w.key(id)
	if !ok {
		return errors.New("fake: NoSuchEntity")
	}
	w.writes++
	k.Active = active
	return nil
}

func (w *world) Delete(ctx context.Context, id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("Delete %s", rotation.Fingerprint(id))
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	w.writes++
	for i := range w.keys {
		if w.keys[i].ID == id {
			w.keys = append(w.keys[:i], w.keys[i+1:]...)
			break
		}
	}
	return nil
}

// --- Endpoints and DirectProber ---

type endpoints struct{ w *world }

func (e endpoints) List(context.Context) ([]rotationports.Endpoint, error) {
	e.w.mu.Lock()
	e.w.log("Endpoints")
	e.w.mu.Unlock()
	var out []rotationports.Endpoint
	for _, r := range e.w.regions {
		for _, role := range []string{"register", "push"} {
			out = append(out, rotationports.Endpoint{Region: r, Role: role, URL: "https://" + role + "." + r + ".example"})
		}
	}
	return out, nil
}

func (w *world) Prove(ctx context.Context, ep rotationports.Endpoint, key rotationports.NewKey) error {
	w.mu.Lock()
	hook := w.onProve
	w.onProve = nil
	w.mu.Unlock()
	if hook != nil {
		hook()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	w.log("Prove %s %s", ep.Region, ep.Role)
	if w.proveFails {
		return rotationports.ErrForbidden
	}
	if w.proveForbidden > 0 {
		w.proveForbidden--
		return rotationports.ErrForbidden
	}
	if !bytes.Equal(key.Secret, w.secrets[key.ID]) {
		return errors.New("fake: the prover got the wrong secret")
	}
	return nil
}

// --- EdgeConfig and EdgeConfigWriter ---

func (w *world) CurrentVersion(context.Context) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("CurrentVersion")
	if w.versionFails {
		return "", errFake
	}
	return w.current, nil
}

func (w *world) Token(context.Context) (rotation.TokenState, error) {
	return rotation.TokenState{Checked: true, Active: !w.tokenInactive, Expires: w.tokenExpires, RenewHint: "replace it: set-the-token"}, nil
}

func (w *world) Secrets(context.Context) (rotation.SecretState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.secretsCalls++
	if w.onSecrets != nil {
		w.onSecrets(w.secretsCalls)
	}
	return rotation.SecretState{
		Checked: true, Combined: w.combinedSecret, Legacy: w.legacySecrets,
		// Every deploy makes a new version; a rollback serves an older one.
		DeployedIsLatest: w.current == fmt.Sprintf("00000000-0000-0000-0000-%012d", w.nextVer),
	}, nil
}

// --- RunLock ---

type lock struct{ w *world }

func (l lock) Observe(context.Context) (rotationports.LockInfo, error) {
	l.w.mu.Lock()
	defer l.w.mu.Unlock()
	return rotationports.LockInfo{Exists: l.w.lockHeld, Since: l.w.lockSince, Holder: l.w.lockHolder}, nil
}

func (l lock) Take(_ context.Context, holder string) error {
	l.w.mu.Lock()
	defer l.w.mu.Unlock()
	l.w.takes++
	if l.w.lockHeld {
		return rotationports.ErrLockHeld
	}
	l.w.lockHeld, l.w.lockSince, l.w.lockHolder = true, l.w.now, holder
	if l.w.takeAmbiguous {
		// Written, but the answer is lost (a timeout).
		return errFake
	}
	return nil
}

func (l lock) Release(ctx context.Context) error {
	l.w.mu.Lock()
	defer l.w.mu.Unlock()
	if err := l.w.ctxErr(ctx); err != nil {
		return err
	}
	l.w.lockHeld, l.w.lockHolder = false, ""
	return nil
}

func (lock) Where() rotationports.LockLocation {
	return rotationports.LockLocation{Region: r1, Name: "/lock", RemoveByHand: "remove /lock by hand"}
}

// noLock grants every run: it stands for a lock that failed to keep runs apart, so a
// test can show the planner's own guard.
type noLock struct{}

func (noLock) Observe(context.Context) (rotationports.LockInfo, error) {
	return rotationports.LockInfo{}, nil
}
func (noLock) Take(context.Context, string) error { return nil }
func (noLock) Release(context.Context) error      { return nil }
func (noLock) Where() rotationports.LockLocation  { return rotationports.LockLocation{} }

func (w *world) PutCredential(ctx context.Context, key rotationports.NewKey) error {
	w.mu.Lock()
	hook := w.onPut
	w.onPut = nil
	w.mu.Unlock()
	if hook != nil {
		hook()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("PutCredential %s", rotation.Fingerprint(key.ID))
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	if !bytes.Equal(key.Secret, w.secrets[key.ID]) {
		return errors.New("fake: the edge got the wrong secret")
	}
	if w.putSecretFails {
		return errFake
	}
	w.combinedSecret = true
	w.writes++
	if w.putSecretSilent {
		return nil
	}
	w.deploy(key.ID)
	return nil
}

func (w *world) Redeploy(ctx context.Context, version string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("Redeploy")
	if err := w.ctxErr(ctx); err != nil {
		return err
	}
	if w.redeployFails {
		return errFake
	}
	if _, ok := w.versions[version]; !ok {
		return errors.New("fake: no such version")
	}
	w.writes++
	if w.secretsUnversioned {
		// The old code with the newest secret: the edge keeps signing with the new key.
		latest := w.versions[w.current]
		w.deploy(latest)
		return nil
	}
	w.current = version
	return nil
}

func (w *world) DeleteLegacyCredential(context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("DeleteLegacyCredential")
	if w.legacyFails {
		return errFake
	}
	w.legacySecrets = false
	return nil
}

// --- Edge ---

func (w *world) Health(ctx context.Context) (rotation.EdgeHealth, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.ctxErr(ctx); err != nil {
		return rotation.EdgeHealth{}, err
	}
	status := "ok"
	if !w.edgeWorks() {
		status = "down"
	}
	return rotation.EdgeHealth{Reachable: true, Status: status, Credential: rotation.Fingerprint(w.versions[w.current])}, nil
}

func (w *world) ChallengeKID(context.Context) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.edgeWorks() {
		return "", errFake
	}
	if w.challengeKid != "" {
		return w.challengeKid, nil
	}
	complete := map[string]time.Time{}
	for _, kid := range w.kids(r1, rotation.Challenge) {
		if _, ok := w.store[r2]["challenge/"+kid]; ok {
			at, _ := core.ParseKID(kid)
			complete[kid] = at
		}
	}
	kid, ok := core.SelectKID(complete, w.now)
	if !ok {
		return "", errFake
	}
	return kid, nil
}

func (w *world) Probe(context.Context) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.probeFails || !w.edgeWorks() {
		return "unavailable", nil
	}
	return rotation.ProbeResult, nil
}

// --- Reporter and Masker ---

type recorder struct {
	mu       sync.Mutex
	findings []rotation.Finding
	masked   []string
}

func (r *recorder) Report(f rotation.Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.findings = append(r.findings, f)
}

func (r *recorder) Mask(v string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.masked = append(r.masked, v)
}

func (r *recorder) text() string {
	var b strings.Builder
	for _, f := range r.findings {
		b.WriteString(f.Severity.String() + " " + f.Text + "\n")
	}
	return b.String()
}

// countingReader stands in for crypto/rand: distinct bytes on every read, so two staged
// keys differ.
type countingReader struct{ n byte }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		c.n++
		p[i] = c.n
	}
	return len(p), nil
}
