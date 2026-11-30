package relay

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

func TestCurrentKIDIsTheHighestInByteOrder(t *testing.T) {
	tests := []struct {
		name string
		kids []string
		want string
	}{
		{"one", []string{"a"}, "a"},
		{"dated counters", []string{"20261201-1", "20261201-2", "20261130-9"}, "20261201-2"},
		{"later day wins", []string{"20261201-9", "20261202-1"}, "20261202-1"},
		// Byte order, not numeric order: the documented trap of unpadded counters.
		{"unpadded counter sorts as text", []string{"20261201-2", "20261201-10"}, "20261201-2"},
		{"padded counter sorts as expected", []string{"20261201-02", "20261201-10"}, "20261201-10"},
		{"upper case sorts before lower case", []string{"B", "a"}, "a"},
		{"digits sort before letters", []string{"9", "a"}, "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := map[string][]byte{}
			for _, k := range tt.kids {
				keys[k] = key32(1)
			}
			got, ok := CurrentKID(keys)
			if !ok || got != tt.want {
				t.Fatalf("CurrentKID = %q, %v; want %q", got, ok, tt.want)
			}
		})
	}
	if _, ok := CurrentKID(nil); ok {
		t.Fatal("an empty key set has no current kid")
	}
}

func TestBuildRingSignsWithTheHighestKidAndAcceptsAll(t *testing.T) {
	ring, err := BuildRing(core.PurposeTicket, map[string][]byte{"k0": key32(1), "k2": key32(2), "k1": key32(3)})
	if err != nil {
		t.Fatal(err)
	}
	if ring.CurrentKID() != "k2" {
		t.Fatalf("current = %q, want k2", ring.CurrentKID())
	}
	for _, kid := range []string{"k0", "k1", "k2"} {
		if !ring.HasKey(kid) {
			t.Errorf("kid %s must stay accepted", kid)
		}
	}
}

func TestBuildRingRefusesAnInvalidSetWithoutKeyBytes(t *testing.T) {
	secret := strings.Repeat("\x7e", 31)
	for name, keys := range map[string]map[string][]byte{
		"empty":        {},
		"short key":    {"k1": []byte(secret)},
		"bad kid":      {"k.1": key32(1)},
		"kid too long": {strings.Repeat("a", 17): key32(1)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := BuildRing(core.PurposeTicket, keys)
			if err == nil {
				t.Fatal("an invalid key set built a ring")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the error contains key bytes")
			}
		})
	}
}

func TestKeyRingsLoadLazilyAndCacheWithinTheRefreshInterval(t *testing.T) {
	e := newEnv(t)
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 0 {
		t.Fatalf("keys loaded at construction: %d calls", n)
	}
	for range 5 {
		e.ring(core.PurposeTicket)
	}
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 1 {
		t.Fatalf("source asked %d times within the interval, want 1", n)
	}
	e.clock.Advance(DefaultKeyRefresh - time.Second)
	e.ring(core.PurposeTicket)
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 1 {
		t.Fatalf("source asked again before the interval ended: %d", n)
	}
	e.clock.Advance(time.Second)
	e.ring(core.PurposeTicket)
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 2 {
		t.Fatalf("source asked %d times after the interval, want 2", n)
	}
}

func TestKeyRingsAskTheSourceForTheKeyTypeOfEachPurpose(t *testing.T) {
	e := newEnv(t)
	e.ring(core.PurposeTicket)
	e.ring(core.PurposeChallenge)
	e.ring(core.PurposeDeviceRef)
	for _, typ := range []string{"ticket", "challenge", "device-ref"} {
		if e.src.callsOf(typ) != 1 {
			t.Errorf("key type %q asked %d times, want 1", typ, e.src.callsOf(typ))
		}
	}
}

func TestKeyRingsPickUpARotationWithoutARestart(t *testing.T) {
	e := newEnv(t)
	if got := e.ring(core.PurposeTicket).CurrentKID(); got != "k1" {
		t.Fatalf("current = %q, want k1", got)
	}
	e.src.set(ports.KeyTypeTicket, map[string][]byte{"k1": key32(0x11), "k2": key32(0x12)})
	if got := e.ring(core.PurposeTicket).CurrentKID(); got != "k1" {
		t.Fatalf("rotation seen before the refresh interval: %q", got)
	}
	e.clock.Advance(DefaultKeyRefresh)
	ring := e.ring(core.PurposeTicket)
	if ring.CurrentKID() != "k2" || !ring.HasKey("k1") || ring.HasKey("k0") {
		t.Fatalf("ring after rotation = %s", ring)
	}
}

func TestAFailedRefreshKeepsTheLastGoodRingAndIsReportedAsFailing(t *testing.T) {
	e := newEnv(t)
	good := e.ring(core.PurposeTicket)
	if st := e.rings.Status(core.PurposeTicket); !st.Loaded || st.Failing {
		t.Fatalf("status after a good load = %+v", st)
	}
	e.src.fail(errors.New("secret store unreachable"))
	e.clock.Advance(DefaultKeyRefresh)

	got, err := e.rings.Ring(context.Background(), core.PurposeTicket)
	if err != nil {
		t.Fatalf("a failed refresh must not fail the request: %v", err)
	}
	if got != good {
		t.Fatal("the last good ring was replaced")
	}
	if st := e.rings.Status(core.PurposeTicket); !st.Loaded || !st.Failing {
		t.Fatalf("status after a failed refresh = %+v, want loaded and failing", st)
	}

	// The source recovers: the next due refresh clears the failure.
	e.src.fail(nil)
	e.clock.Advance(keyRetry)
	e.ring(core.PurposeTicket)
	if st := e.rings.Status(core.PurposeTicket); st.Failing {
		t.Fatalf("status after recovery = %+v, want not failing", st)
	}
}

func TestARefreshThatYieldsAnInvalidSetKeepsTheLastGoodRing(t *testing.T) {
	e := newEnv(t)
	good := e.ring(core.PurposeChallenge)
	e.src.set(ports.KeyTypeChallenge, map[string][]byte{"k9": []byte("too short")})
	e.clock.Advance(DefaultKeyRefresh)
	got, err := e.rings.Ring(context.Background(), core.PurposeChallenge)
	if err != nil || got != good {
		t.Fatalf("invalid refreshed set replaced the good ring (err %v)", err)
	}
	if !e.rings.Status(core.PurposeChallenge).Failing {
		t.Fatal("an invalid refreshed set must show as failing")
	}
}

func TestAFailedFirstLoadIsAnErrorAndIsNotRetriedOnEveryRequest(t *testing.T) {
	e := newEnv(t)
	e.src.fail(errors.New("down"))
	for range 4 {
		if _, err := e.rings.Ring(context.Background(), core.PurposeTicket); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("err = %v, want ErrKeysUnavailable", err)
		}
	}
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 1 {
		t.Fatalf("a broken source was asked %d times within the retry delay, want 1", n)
	}
	if st := e.rings.Status(core.PurposeTicket); st.Loaded || !st.Failing {
		t.Fatalf("status = %+v, want not loaded and failing", st)
	}
	e.src.fail(nil)
	e.clock.Advance(keyRetry)
	if _, err := e.rings.Ring(context.Background(), core.PurposeTicket); err != nil {
		t.Fatalf("no recovery after the retry delay: %v", err)
	}
}

func TestKeyRingsErrorsCarryNoSourceDetail(t *testing.T) {
	e := newEnv(t)
	e.src.fail(errors.New("parameter /prefix/app/ticket/20261201-1 denied"))
	_, err := e.rings.Ring(context.Background(), core.PurposeTicket)
	if err == nil || strings.Contains(err.Error(), "20261201") || strings.Contains(err.Error(), "denied") {
		t.Fatalf("error leaks source detail: %v", err)
	}
}

func TestACancelledRequestDoesNotCountAsAFailedLoad(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.rings.Ring(ctx, core.PurposeTicket); err != nil {
		t.Fatalf("a cancelled request context broke the load: %v", err)
	}
}

func TestKeyRingsAreSafeForConcurrentUse(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := []core.Purpose{core.PurposeTicket, core.PurposeChallenge, core.PurposeDeviceRef}[i%3]
			for range 20 {
				if _, err := e.rings.Ring(context.Background(), p); err != nil {
					t.Error(err)
					return
				}
				e.rings.Status(p)
			}
		}()
	}
	wg.Wait()
	if n := e.src.callsOf(ports.KeyTypeTicket); n != 1 {
		t.Fatalf("concurrent first requests loaded the ring %d times, want 1", n)
	}
}

func TestAnUnknownPurposeHasNoRing(t *testing.T) {
	e := newEnv(t)
	if _, err := e.rings.Ring(context.Background(), core.Purpose("bogus")); err == nil {
		t.Fatal("an unknown purpose returned a ring")
	}
}
