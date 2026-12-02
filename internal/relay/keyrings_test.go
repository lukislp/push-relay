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

func TestBuildRingSignsWithTheHighestKidAndAcceptsAll(t *testing.T) {
	ring, err := BuildRing(core.PurposeTicket, map[string][]byte{"k0": key32(1), "k2": key32(2), "k1": key32(3)})
	if err != nil {
		t.Fatal(err)
	}
	if ring.CurrentKID(testNow) != "k2" {
		t.Fatalf("current = %q, want k2", ring.CurrentKID(testNow))
	}
	for _, kid := range []string{"k0", "k1", "k2"} {
		if !ring.HasKey(kid) {
			t.Errorf("kid %s must stay accepted", kid)
		}
	}
}

func TestBuildRingRefusesAnEmptySet(t *testing.T) {
	if _, err := BuildRing(core.PurposeTicket, nil); !errors.Is(err, ports.ErrNoKeys) {
		t.Fatalf("err = %v, want ports.ErrNoKeys", err)
	}
}

// A kid that is staged for a later hour is loaded at once, signs only from its hour, and
// the ring is not rebuilt for that: the switch happens at issue time (ADR 0002, 3.1).
func TestAStagedKidIsLoadedButSignsOnlyFromItsHour(t *testing.T) {
	const old, next = "20261130-1", "2026120612-1"
	for _, p := range []core.Purpose{core.PurposeTicket, core.PurposeChallenge, core.PurposeDeviceRef} {
		ring, err := BuildRing(p, map[string][]byte{old: key32(1), next: key32(2)})
		if err != nil {
			t.Fatal(err)
		}
		hour := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		for _, tc := range []struct {
			now  time.Time
			want string
		}{
			{hour.Add(-24 * time.Hour), old},
			{hour.Add(-time.Second), old},
			{hour, next},
			{hour.Add(time.Hour), next},
		} {
			if got := ring.CurrentKID(tc.now); got != tc.want {
				t.Errorf("%s at %s: current = %q, want %q", p, tc.now.Format(time.RFC3339), got, tc.want)
			}
		}
		if !ring.HasKey(next) {
			t.Errorf("%s: the staged kid must be loaded and accepted for verifying", p)
		}
	}
}

func TestBuildRingRefusesAnInvalidSetWithoutKeyBytes(t *testing.T) {
	secret := strings.Repeat("\x7e", 31)
	for name, keys := range map[string]map[string][]byte{
		"empty":                     {},
		"short key":                 {"k1": []byte(secret)},
		"bad kid":                   {"k.1": key32(1)},
		"kid too long":              {strings.Repeat("a", 17): key32(1)},
		"date-shaped, not a date":   {"20261340-1": key32(1)},
		"hour-shaped, hour 24":      {"2026113024-1": key32(1)},
		"one bad kid beside a good": {"20261130-1": key32(1), "2026113099-1": key32(2)},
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
	if got := e.ring(core.PurposeTicket).CurrentKID(e.clock.Now()); got != "k1" {
		t.Fatalf("current = %q, want k1", got)
	}
	e.src.set(ports.KeyTypeTicket, map[string][]byte{"k1": key32(0x11), "k2": key32(0x12)})
	if got := e.ring(core.PurposeTicket).CurrentKID(e.clock.Now()); got != "k1" {
		t.Fatalf("rotation seen before the refresh interval: %q", got)
	}
	e.clock.Advance(DefaultKeyRefresh)
	ring := e.ring(core.PurposeTicket)
	if ring.CurrentKID(e.clock.Now()) != "k2" || !ring.HasKey("k1") || ring.HasKey("k0") {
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

// A kid staged ahead of time arrives with a refresh and starts to sign at its hour. An
// instance whose refreshes fail from then on still switches on time, because the ring
// holds the activation time and decides at issue time (ADR 0002, 3.1 and 3.5).
func TestAnInstanceWithAFailingRefreshStillSwitchesAtTheActivationHour(t *testing.T) {
	e := newEnv(t)
	e.clock.t = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	e.src.set(ports.KeyTypeChallenge, map[string][]byte{"20261130-1": key32(0x21)})
	if got := e.ring(core.PurposeChallenge).CurrentKID(e.clock.Now()); got != "20261130-1" {
		t.Fatalf("current = %q before the staging", got)
	}

	// The rotator stages the next kid for 12:00. The next refresh loads it, but it does not sign yet.
	e.src.set(ports.KeyTypeChallenge, map[string][]byte{"20261130-1": key32(0x21), "2026120612-1": key32(0x22)})
	e.clock.Advance(DefaultKeyRefresh)
	ring := e.ring(core.PurposeChallenge)
	if !ring.HasKey("2026120612-1") || ring.CurrentKID(e.clock.Now()) != "20261130-1" {
		t.Fatalf("staged kid: ring = %s, current = %q", ring, ring.CurrentKID(e.clock.Now()))
	}

	// From now on every refresh fails; the old ring stays.
	e.src.fail(errors.New("secret store unreachable"))
	e.clock.Advance(3 * time.Hour) // 12:10
	got, err := e.rings.Ring(context.Background(), core.PurposeChallenge)
	if err != nil || got != ring {
		t.Fatalf("a failing refresh must keep the last good ring (err %v)", err)
	}
	if st := e.rings.Status(core.PurposeChallenge); !st.Failing {
		t.Fatal("the ring must show as failing")
	}
	if cur := got.CurrentKID(e.clock.Now()); cur != "2026120612-1" {
		t.Fatalf("current = %q after the activation hour, want the staged kid", cur)
	}
}

// Two regions are two sources. Whichever region an instance reads, both hold the staged kid
// well before its hour, so every instance signs with the same kid from that hour on.
func TestTwoInstancesThatLoadedAtDifferentTimesAgreeOnTheKidFromTheActivationHour(t *testing.T) {
	staged := map[string][]byte{"20261130-1": key32(0x21), "2026120612-1": key32(0x22)}
	a, b := newEnv(t), newEnv(t)
	a.clock.t = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)  // loaded three days ahead
	b.clock.t = time.Date(2026, 12, 6, 11, 55, 0, 0, time.UTC) // loaded five minutes ahead
	a.src.set(ports.KeyTypeChallenge, staged)
	b.src.set(ports.KeyTypeChallenge, staged)
	ra, rb := a.ring(core.PurposeChallenge), b.ring(core.PurposeChallenge)
	for _, tc := range []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 12, 6, 11, 59, 59, 0, time.UTC), "20261130-1"},
		{time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC), "2026120612-1"},
	} {
		if x, y := ra.CurrentKID(tc.now), rb.CurrentKID(tc.now); x != tc.want || y != tc.want {
			t.Errorf("at %s: instances sign with %q and %q, want both %q", tc.now.Format(time.RFC3339), x, y, tc.want)
		}
	}
}
