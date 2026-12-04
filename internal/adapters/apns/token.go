package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// signedToken is one provider token with what the cache needs to judge it.
type signedToken struct {
	value  string
	kid    string
	issued time.Time
}

// tokenCache holds the provider token of one environment. It renews the token by
// age, and on request when the provider reports it expired or invalid.
//
// Renewal age: the provider wants a token no more often than every 20 minutes
// and rejects one older than 60. The cache renews at TokenRenewAfter (default 40
// minutes, bounded to 20..55): halfway into the window, so a token is never
// renewed early even if the clock is a few minutes off, and never used near the
// hour limit even when a request waits for a slow connection. The age is
// checked on every use, so a process that was frozen for longer than the
// renewal age gets a new token before its first request.
type tokenCache struct {
	keyType string
	teamID  string
	keys    KeySource
	clock   Clock
	renew   time.Duration
	// onKeyChange runs when the signing kid changes (a rotation): the provider ties a
	// connection to the first key it saw and wants a new connection for another key.
	onKeyChange func()

	mu  sync.Mutex
	cur *signedToken
	// failure is the error of the last renewal that failed, nil after a success; failedAt is when.
	failure  error
	failedAt time.Time
}

const (
	// tokenStaleLimit is the age up to which a token that is due for renewal is still used when
	// the renewal fails. The provider accepts a token for 60 minutes; five minutes stay as margin
	// for a slow connection and a clock that is a little off.
	tokenStaleLimit = 55 * time.Minute
	// renewRetryInterval is how soon a failed renewal is tried again. Until then the failure is
	// remembered, so a key source that is down is not asked again by every push and every
	// readiness check (and the time under the mutex is not spent on it).
	renewRetryInterval = 30 * time.Second
)

// current returns a token that is valid by age, renewing it when needed.
//
// A renewal that fails (the key source is down) does not take the gateway down while the token
// in hand is still valid at the provider: it keeps serving that token until tokenStaleLimit and
// tries again after renewRetryInterval. Only when there is no usable token does the failure
// reach the caller; Ready then reports it without asking the source again before the interval
// has passed.
func (c *tokenCache) current(ctx context.Context) (signedToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if c.cur != nil {
		if age := now.Sub(c.cur.issued); age >= 0 && age < c.renew {
			return *c.cur, nil
		}
	}
	if c.failure != nil {
		if since := now.Sub(c.failedAt); since >= 0 && since < renewRetryInterval {
			return c.fallbackLocked(now, c.failure)
		}
	}
	tok, err := c.renewLocked(ctx, now)
	if err != nil {
		c.failure, c.failedAt = err, now
		return c.fallbackLocked(now, err)
	}
	c.failure = nil
	return tok, nil
}

// fallbackLocked returns the token in hand when it is still within tokenStaleLimit, and err
// otherwise.
func (c *tokenCache) fallbackLocked(now time.Time, err error) (signedToken, error) {
	if c.cur != nil {
		if age := now.Sub(c.cur.issued); age >= 0 && age < tokenStaleLimit {
			return *c.cur, nil
		}
	}
	return signedToken{}, err
}

// replace returns a new token after the provider refused stale. When another
// caller already replaced it, that newer token is returned and no second
// renewal happens.
func (c *tokenCache) replace(ctx context.Context, stale string) (signedToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil && c.cur.value != stale {
		return *c.cur, nil
	}
	tok, err := c.renewLocked(ctx, c.clock.Now())
	if err == nil {
		c.failure = nil
	}
	return tok, err
}

func (c *tokenCache) renewLocked(ctx context.Context, now time.Time) (signedToken, error) {
	keys, err := c.keys.Keys(ctx, c.keyType)
	if err != nil {
		return signedToken{}, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}
	kid, key, err := selectKey(keys)
	if err != nil {
		return signedToken{}, err
	}
	value, err := signToken(key, kid, c.teamID, now)
	if err != nil {
		return signedToken{}, err
	}
	tok := &signedToken{value: value, kid: kid, issued: now}
	if c.cur != nil && c.cur.kid != kid && c.onKeyChange != nil {
		c.onKeyChange()
	}
	c.cur = tok
	return *tok, nil
}

// selectKey picks the key with the highest kid in byte order: the repository's
// rotation rule (infra/README.md): the highest kid signs, the one below it is
// still valid at the provider. It does not fall back to a lower kid when the
// highest is unusable, because that would hide a broken rotation.
func selectKey(keys map[string][]byte) (string, *ecdsa.PrivateKey, error) {
	var kid string
	for k := range keys {
		if kid == "" || k > kid {
			kid = k
		}
	}
	if kid == "" {
		return "", nil, ErrNoKey
	}
	if !validKeyID(kid) {
		return "", nil, ErrKeyInvalid
	}
	key, err := parseP8(keys[kid])
	if err != nil {
		return "", nil, err
	}
	return kid, key, nil
}

// validKeyID reports whether s is a provider key id: 10 upper-case letters or digits.
func validKeyID(s string) bool { return validTeamID(s) }

// parseP8 reads the PEM text of a .p8 file: exactly one PRIVATE KEY block
// (PKCS#8) with nothing but white space before and after it, and a P-256 EC key
// inside. Every failure is ErrKeyInvalid; the error says nothing about the input.
func parseP8(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(pemBytes), []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, ErrKeyInvalid // the PEM decoder would skip leading text
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrKeyInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrKeyInvalid
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, ErrKeyInvalid
	}
	return key, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
}

type jwtClaims struct {
	ISS string `json:"iss"`
	IAT int64  `json:"iat"`
}

var b64url = base64.RawURLEncoding

// signToken builds the ES256 token: header {alg, kid}, claims {iss, iat}, and the
// signature as the 64-byte r || s form JWT wants (not ASN.1).
func signToken(key *ecdsa.PrivateKey, kid, teamID string, now time.Time) (string, error) {
	h, err := json.Marshal(jwtHeader{Alg: "ES256", KID: kid})
	if err != nil {
		return "", ErrKeyInvalid
	}
	cl, err := json.Marshal(jwtClaims{ISS: teamID, IAT: now.Unix()})
	if err != nil {
		return "", ErrKeyInvalid
	}
	signingInput := b64url.EncodeToString(h) + "." + b64url.EncodeToString(cl)
	digest := sha256.Sum256([]byte(signingInput))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return "", ErrKeyInvalid
	}
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) != 0 {
		return "", ErrKeyInvalid
	}
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	return signingInput + "." + b64url.EncodeToString(raw), nil
}
