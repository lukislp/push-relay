package rotationports

import (
	"fmt"
	"strings"
	"testing"
)

func TestNewKeyNeverPrintsAndWipes(t *testing.T) {
	secret := []byte("a-secret-access-key-value-0123456789")
	k := NewKey{ID: "AKIDEXAMPLE0000002", Secret: secret}
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %q %x", k, k, k, k, k, k), k.String(), k.GoString()} {
		if strings.Contains(s, "secret-access") || strings.Contains(s, "AKID") {
			t.Fatalf("a new key prints: %s", s)
		}
	}
	k.Wipe()
	if k.Secret != nil {
		t.Fatal("Wipe kept the slice")
	}
	for _, b := range secret {
		if b != 0 {
			t.Fatal("Wipe did not zero the buffer")
		}
	}
}
