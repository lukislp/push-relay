package apns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

func splitJWT(t *testing.T, authorization string) (header, claims string, sig []byte, signingInput string) {
	t.Helper()
	raw, ok := strings.CutPrefix(authorization, "bearer ")
	if !ok {
		t.Fatalf("authorization is not a bearer token")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	h, err1 := b64url.DecodeString(parts[0])
	c, err2 := b64url.DecodeString(parts[1])
	s, err3 := b64url.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal("token parts are not base64url")
	}
	return string(h), string(c), s, parts[0] + "." + parts[1]
}

func verifyES256(t *testing.T, pub *ecdsa.PublicKey, signingInput string, sig []byte) bool {
	t.Helper()
	if len(sig) != 64 {
		t.Fatalf("signature has %d bytes, want 64 (r || s)", len(sig))
	}
	digest := sha256.Sum256([]byte(signingInput))
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
	if err != nil {
		t.Fatal(err)
	}
	return ecdsa.VerifyASN1(pub, digest[:], der)
}

func lastAuthorization(h *harness) string {
	reqs := h.prod.requests()
	return reqs[len(reqs)-1].Header.Get("Authorization")
}

func TestProviderTokenIsAnES256JWTWithKidIssuerAndIssueTime(t *testing.T) {
	h := newHarness(t)
	h.deliver(alertPush())
	hdr, claims, sig, input := splitJWT(t, lastAuthorization(h))
	if hdr != `{"alg":"ES256","kid":"`+testKID+`"}` {
		t.Errorf("header = %s", hdr)
	}
	if claims != `{"iss":"`+testTeam+`","iat":1795467000}` {
		t.Errorf("claims = %s", claims)
	}
	if !verifyES256(t, &h.key.priv.PublicKey, input, sig) {
		t.Error("signature does not verify with the public key")
	}
}

func TestProviderTokenIsNeverRenewedTooEarlyAndNeverUsedTooOld(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Timeouts.FreshConnectionAfter = 48 * time.Hour })
	var iats []int64
	var ages []time.Duration
	for step := 0; step < 180; step++ { // three hours, one push a minute
		h.deliver(alertPush())
		_, claims, _, _ := splitJWT(t, lastAuthorization(h))
		var c struct{ IAT int64 }
		if err := json.Unmarshal([]byte(strings.ReplaceAll(claims, `"iat"`, `"IAT"`)), &c); err != nil {
			t.Fatal(err)
		}
		if len(iats) == 0 || iats[len(iats)-1] != c.IAT {
			iats = append(iats, c.IAT)
		}
		ages = append(ages, h.clock.Now().Sub(time.Unix(c.IAT, 0)))
		h.clock.Advance(time.Minute)
	}
	for i := 1; i < len(iats); i++ {
		if gap := time.Duration(iats[i]-iats[i-1]) * time.Second; gap < 20*time.Minute {
			t.Errorf("token renewed after %v, the provider allows one change every 20 minutes", gap)
		}
	}
	if len(iats) < 4 {
		t.Errorf("only %d tokens in three hours", len(iats))
	}
	for _, a := range ages {
		if a >= 60*time.Minute || a < 0 {
			t.Errorf("a token of age %v was used", a)
		}
	}
	if h.keys.callCount() != len(iats) {
		t.Errorf("the key source was asked %d times for %d tokens: keys are read on renewal only", h.keys.callCount(), len(iats))
	}
}

func TestProviderTokenIsRenewedBeforeTheFirstPushAfterALongFreeze(t *testing.T) {
	h := newHarness(t)
	h.deliver(alertPush())
	first := lastAuthorization(h)
	h.clock.Advance(3 * time.Hour) // the process was frozen
	h.deliver(alertPush())
	if lastAuthorization(h) == first {
		t.Fatal("the stale token was used")
	}
	_, claims, _, _ := splitJWT(t, lastAuthorization(h))
	if !strings.Contains(claims, `"iat":`+itoa(h.clock.Now().Unix())) {
		t.Errorf("claims = %s", claims)
	}
}

func TestExpiredOrInvalidTokenAnswersRenewOnceAndRetryOnce(t *testing.T) {
	for _, reason := range []string{"ExpiredProviderToken", "InvalidProviderToken"} {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t)
			h.prod.script = func(i int, _ seen) answer {
				if i == 0 {
					return answer{status: 403, reason: reason}
				}
				return answer{status: 200}
			}
			if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
				t.Fatalf("result = %v", res)
			}
			reqs := h.prod.requests()
			if len(reqs) != 2 {
				t.Fatalf("%d requests, want 2", len(reqs))
			}
			a, b := reqs[0].Header.Get("Authorization"), reqs[1].Header.Get("Authorization")
			if a == b {
				t.Error("the retry used the same token")
			}
			if h.keys.callCount() != 2 {
				t.Errorf("key source asked %d times, want 2 (keys are re-read on a forced renewal)", h.keys.callCount())
			}
		})
	}
}

func TestARefusedTokenIsRetriedOnlyOnce(t *testing.T) {
	h := newHarness(t)
	h.prod.script = status(403, "ExpiredProviderToken")
	res := h.deliver(alertPush())
	if res != core.Unavailable(false) {
		t.Errorf("result = %v", res)
	}
	if n := len(h.prod.requests()); n != 2 {
		t.Errorf("%d requests, want exactly 2", n)
	}
}

func TestOtherAnswersDoNotTriggerARenewalOrRetry(t *testing.T) {
	for _, tt := range []struct {
		code   int
		reason string
	}{{403, "Forbidden"}, {403, "MissingProviderToken"}, {429, "TooManyProviderTokenUpdates"}, {400, "BadTopic"}, {500, "InternalServerError"}, {410, "Unregistered"}} {
		h := newHarness(t)
		h.prod.script = status(tt.code, tt.reason)
		h.deliver(alertPush())
		if n := len(h.prod.requests()); n != 1 {
			t.Errorf("%d %s: %d requests, want 1", tt.code, tt.reason, n)
		}
	}
}

func TestUnrelatedKeyIDAnswerOpensANewConnectionAndRetriesOnce(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Timeouts.FreshConnectionAfter = 48 * time.Hour })
	h.prod.script = func(i int, _ seen) answer {
		if i == 0 {
			return answer{status: 403, reason: "UnrelatedKeyIdInToken"}
		}
		return answer{status: 200}
	}
	if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
		t.Fatalf("result = %v", res)
	}
	h.prod.mu.Lock()
	conns := len(h.prod.conns)
	h.prod.mu.Unlock()
	if conns != 2 {
		t.Errorf("%d connections, want 2: the retry must use a new one", conns)
	}
}

func TestARotationToAHigherKidSwitchesToANewConnection(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Timeouts.FreshConnectionAfter = 48 * time.Hour })
	h.deliver(alertPush())
	newer := newTestKey(t)
	h.keys.set(KeyTypeProduction, "KEYID00002", newer.pem)
	h.clock.Advance(41 * time.Minute)
	h.deliver(alertPush())
	hdr, _, sig, input := splitJWT(t, lastAuthorization(h))
	if !strings.Contains(hdr, `"kid":"KEYID00002"`) || !verifyES256(t, &newer.priv.PublicKey, input, sig) {
		t.Error("the new key did not sign")
	}
	h.prod.mu.Lock()
	conns := len(h.prod.conns)
	h.prod.mu.Unlock()
	if conns != 2 {
		t.Errorf("%d connections, want 2 after a key rotation", conns)
	}
}

func TestTheHighestKidInByteOrderSigns(t *testing.T) {
	h := newHarness(t)
	k2, k3 := newTestKey(t), newTestKey(t)
	h.keys.set(KeyTypeProduction, "KEYID00003", k3.pem)
	h.keys.set(KeyTypeProduction, "KEYID00002", k2.pem)
	h.keys.set(KeyTypeProduction, "AAAAAAAAAA", newTestKey(t).pem)
	h.deliver(alertPush())
	hdr, _, sig, input := splitJWT(t, lastAuthorization(h))
	if !strings.Contains(hdr, `"kid":"KEYID00003"`) {
		t.Errorf("header = %s", hdr)
	}
	if !verifyES256(t, &k3.priv.PublicKey, input, sig) {
		t.Error("the highest kid's key did not sign")
	}
}

func TestAnUnusableHighestKeyIsNotReplacedByALowerOne(t *testing.T) {
	h := newHarness(t)
	h.keys.set(KeyTypeProduction, "KEYID00009", []byte("not a key"))
	res, err := h.gw.Deliver(t.Context(), alertPush())
	if err != nil || res != core.Unavailable(false) {
		t.Errorf("result %v, error %v", res, err)
	}
	if len(h.prod.requests()) != 0 {
		t.Error("a request was sent")
	}
	if err := h.gw.Ready(t.Context()); !errors.Is(err, ErrKeyInvalid) {
		t.Errorf("Ready = %v, want the key failure", err)
	}
}

func TestEnvironmentsUseTheirOwnKeyType(t *testing.T) {
	h := newHarness(t)
	devKey := newTestKey(t)
	h.keys.set(KeyTypeDevelopment, "DEVKEY0001", devKey.pem)
	h.keys.mu.Lock()
	delete(h.keys.keys[KeyTypeDevelopment], testKID)
	h.keys.mu.Unlock()
	p := alertPush()
	p.Environment = core.EnvDevelopment
	h.deliver(p)
	reqs := h.dev.requests()
	hdr, _, sig, input := splitJWT(t, reqs[0].Header.Get("Authorization"))
	if !strings.Contains(hdr, `"kid":"DEVKEY0001"`) || !verifyES256(t, &devKey.priv.PublicKey, input, sig) {
		t.Error("the development environment did not use the development key")
	}
}

func TestMalformedKeysAreRejectedWithoutLeakingThem(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	good := newTestKey(t)
	sec1DER, _ := x509.MarshalECPrivateKey(good.priv)
	pubDER, _ := x509.MarshalPKIXPublicKey(&good.priv.PublicKey)

	cases := map[string][]byte{
		"wrong curve":          pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}),
		"wrong key type":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}),
		"sec1 block":           pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER}),
		"public key":           pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		"trailing data":        append(append([]byte{}, good.pem...), []byte("trailing garbage")...),
		"second block":         append(append([]byte{}, good.pem...), good.pem...),
		"pem headers":          pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"x": "y"}, Bytes: p384DER[:0]}),
		"garbage":              []byte("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n"),
		"empty":                nil,
		"truncated der":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER[:40]}),
		"leading text":         append([]byte("note\n"), good.pem...),
		"raw der without pem":  p384DER,
		"correct and trailing": append(append([]byte{}, good.pem...), []byte("x")...),
	}
	for name, in := range cases {
		key, err := parseP8(in)
		if key != nil || !errors.Is(err, ErrKeyInvalid) {
			t.Errorf("%s: key %v, err %v", name, key != nil, err)
			continue
		}
		for _, secret := range [][]byte{p384DER, rsaDER, sec1DER, good.pem} {
			if len(secret) > 20 && strings.Contains(err.Error(), string(secret[10:20])) {
				t.Errorf("%s: the error echoes key bytes", name)
			}
		}
	}
	// Leading text before the block is tolerated by the PEM decoder only as ignorable
	// content; the key itself must parse when nothing but white space follows it.
	if _, err := parseP8(append(append([]byte{}, good.pem...), "\n \n"...)); err != nil {
		t.Errorf("trailing white space was refused: %v", err)
	}
	if _, err := parseP8(good.pem); err != nil {
		t.Errorf("a correct key was refused: %v", err)
	}
}

func TestMalformedKeyIDsAreRejected(t *testing.T) {
	good := newTestKey(t)
	for _, kid := range []string{"short", "lowercase1", "KEYID0000!", "KEYID000011", "", "KEY ID0001"} {
		if _, _, err := selectKey(map[string][]byte{kid: good.pem}); err == nil {
			t.Errorf("kid %q accepted", kid)
		}
	}
	if _, _, err := selectKey(nil); !errors.Is(err, ErrNoKey) {
		t.Errorf("no keys: %v", err)
	}
}

// A key source failure happens before anything is written: the verdict is "nothing sent"
// (unavailable, handed_off false) with a nil error, because a non-nil error would make the
// application layer answer handed_off true (ports.PushGateway). The failure stays visible
// through Ready, whose error carries no secrets.
func TestAFailingKeySourceGivesUnavailableNotHandedOffWithoutAnErrorAndSendsNothing(t *testing.T) {
	h := newHarness(t)
	h.keys.err = errors.New("parameter store timed out")
	res, err := h.gw.Deliver(t.Context(), alertPush())
	if err != nil || res != core.Unavailable(false) {
		t.Errorf("result %v, error %v, want unavailable handed_off false and a nil error", res, err)
	}
	if n := len(h.prod.requests()); n != 0 {
		t.Errorf("%d requests reached the provider", n)
	}
	rerr := h.gw.Ready(t.Context())
	if !errors.Is(rerr, ErrKeysUnavailable) {
		t.Fatalf("Ready = %v, want ErrKeysUnavailable", rerr)
	}
	if strings.Contains(rerr.Error(), testToken) {
		t.Error("the error contains the device token")
	}
}

// productionOnly serves one environment, so Ready asks about the one token the test follows.
func productionOnly(c *Config) { c.Environments = []core.Environment{core.EnvProduction} }

func TestAFailedRenewalKeepsServingTheTokenInHandUntilItIsNearlyExpired(t *testing.T) {
	h := newHarness(t, productionOnly, func(c *Config) { c.Timeouts.FreshConnectionAfter = 48 * time.Hour })
	h.deliver(alertPush())
	first := lastAuthorization(h)
	h.keys.err = errors.New("parameter store down")

	h.clock.Advance(41 * time.Minute) // due for renewal, still valid at the provider
	if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
		t.Fatalf("result = %v, want the push to go out on the token in hand", res)
	}
	if lastAuthorization(h) != first {
		t.Error("another token was used although the key source is down")
	}
	if err := h.gw.Ready(t.Context()); err != nil {
		t.Errorf("Ready = %v, want ready while the token in hand is usable", err)
	}

	h.clock.Advance(13 * time.Minute) // 54 minutes: still within the stale limit
	if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
		t.Fatalf("at 54 minutes: result = %v", res)
	}

	h.clock.Advance(2 * time.Minute) // 56 minutes: too close to the provider's limit
	if res := h.deliver(alertPush()); res != core.Unavailable(false) {
		t.Errorf("at 56 minutes: result = %v, want unavailable (nothing sent)", res)
	}
	if err := h.gw.Ready(t.Context()); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("Ready = %v, want ErrKeysUnavailable", err)
	}
}

func TestAFailedRenewalIsNotRetriedBeforeTheRetryInterval(t *testing.T) {
	h := newHarness(t, productionOnly)
	h.deliver(alertPush())
	h.keys.err = errors.New("parameter store down")
	h.clock.Advance(41 * time.Minute)
	before := h.keys.callCount()
	for i := 0; i < 5; i++ {
		h.deliver(alertPush())
		_ = h.gw.Ready(t.Context())
	}
	if n := h.keys.callCount() - before; n != 1 {
		t.Errorf("key source asked %d times within the retry interval, want 1", n)
	}
	h.clock.Advance(renewRetryInterval)
	h.deliver(alertPush())
	if n := h.keys.callCount() - before; n != 2 {
		t.Errorf("key source asked %d times after the interval, want 2", n)
	}
}

func TestTheTokenIsRenewedAsSoonAsTheKeySourceIsBackAndTheIntervalPassed(t *testing.T) {
	h := newHarness(t, productionOnly, func(c *Config) { c.Timeouts.FreshConnectionAfter = 48 * time.Hour })
	h.deliver(alertPush())
	first := lastAuthorization(h)
	h.keys.err = errors.New("parameter store down")
	h.clock.Advance(41 * time.Minute)
	h.deliver(alertPush())
	h.keys.err = nil
	h.clock.Advance(renewRetryInterval)
	h.deliver(alertPush())
	if lastAuthorization(h) == first {
		t.Error("the token was not renewed after the key source came back")
	}
}

func TestNoUsableTokenAtAllStillReportsTheFailureAndRetriesAfterTheInterval(t *testing.T) {
	h := newHarness(t, productionOnly)
	h.keys.err = errors.New("parameter store down")
	for i := 0; i < 3; i++ {
		if res := h.deliver(alertPush()); res != core.Unavailable(false) {
			t.Fatalf("result = %v", res)
		}
	}
	if n := h.keys.callCount(); n != 1 {
		t.Errorf("key source asked %d times, want 1 within the interval", n)
	}
	h.keys.err = nil
	h.clock.Advance(renewRetryInterval)
	if res := h.deliver(alertPush()); res.Code != core.ResultAccepted {
		t.Errorf("result = %v after recovery", res)
	}
}

func TestConcurrentPushesShareOneRenewal(t *testing.T) {
	h := newHarness(t)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			_, _ = h.gw.Deliver(t.Context(), alertPush())
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if n := h.keys.callCount(); n != 1 {
		t.Errorf("key source asked %d times, want 1", n)
	}
}

func itoa(n int64) string { return big.NewInt(n).String() }
