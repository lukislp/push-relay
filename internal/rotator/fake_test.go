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

	calls  []string
	writes int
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

func (w *world) PutKey(_ context.Context, region string, t rotation.KeyType, kid string, value []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("PutKey %s %s %s", region, t, kid)
	if w.failPut[region] {
		return errFake
	}
	name := string(t) + "/" + kid
	if _, exists := w.store[region][name]; exists {
		return rotationports.ErrKeyExists
	}
	w.writes++
	w.store[region][name] = append([]byte(nil), value...)
	return nil
}

func (w *world) DeleteKey(_ context.Context, region string, t rotation.KeyType, kid string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("DeleteKey %s %s %s", region, t, kid)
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

func (w *world) Delete(_ context.Context, id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("Delete %s", rotation.Fingerprint(id))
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
	var out []rotationports.Endpoint
	for _, r := range e.w.regions {
		for _, role := range []string{"register", "push"} {
			out = append(out, rotationports.Endpoint{Region: r, Role: role, URL: "https://" + role + "." + r + ".example"})
		}
	}
	return out, nil
}

func (w *world) Prove(_ context.Context, ep rotationports.Endpoint, key rotationports.NewKey) error {
	w.mu.Lock()
	defer w.mu.Unlock()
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
	return w.current, nil
}

func (w *world) Token(context.Context) (rotation.TokenState, error) {
	return rotation.TokenState{Checked: true, Active: !w.tokenInactive}, nil
}

func (w *world) PutCredential(_ context.Context, key rotationports.NewKey) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("PutCredential %s", rotation.Fingerprint(key.ID))
	if !bytes.Equal(key.Secret, w.secrets[key.ID]) {
		return errors.New("fake: the edge got the wrong secret")
	}
	if w.putSecretFails {
		return errFake
	}
	w.writes++
	if w.putSecretSilent {
		return nil
	}
	w.deploy(key.ID)
	return nil
}

func (w *world) Redeploy(_ context.Context, version string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log("Redeploy")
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
	return nil
}

// --- Edge ---

func (w *world) Health(context.Context) (rotation.EdgeHealth, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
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
