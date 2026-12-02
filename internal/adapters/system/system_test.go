package system

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/ports"
)

var _ ports.Clock = Clock{}

func TestClockIsUTCAndCurrent(t *testing.T) {
	before := time.Now()
	got := Clock{}.Now()
	if got.Location() != time.UTC {
		t.Errorf("location = %v, want UTC", got.Location())
	}
	if got.Before(before.Add(-time.Second)) || got.After(time.Now().Add(time.Second)) {
		t.Errorf("clock %v is not now", got)
	}
}

func TestSleepWaitsOrStopsWithTheContext(t *testing.T) {
	if err := (Clock{}).Sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (Clock{}).Sleep(ctx, time.Hour); err == nil {
		t.Fatal("a cancelled sleep returned no error")
	}
}

func TestRandomYieldsDifferentBytesEachTime(t *testing.T) {
	a, b := make([]byte, 32), make([]byte, 32)
	if _, err := io.ReadFull(Random(), a); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(Random(), b); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || bytes.Equal(a, make([]byte, 32)) {
		t.Fatal("the random source returned a constant")
	}
}
