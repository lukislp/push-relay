package appattest

import "encoding/asn1"

// Minimal CBOR writers for hand-built inputs. The strict-decoding tests need
// bytes a CBOR encoder would never produce (duplicate keys, indefinite
// lengths, tags), so they are written by hand.

func head(major byte, n int) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)} //nolint:gosec // test encoder: n < 24
	case n < 256:
		return []byte{m | 24, byte(n)} //nolint:gosec // test encoder: n < 256
	default:
		return []byte{m | 25, byte(n >> 8), byte(n)} //nolint:gosec // test encoder: n < 65536
	}
}

func bstr(b []byte) []byte { return append(head(2, len(b)), b...) }
func tstr(s string) []byte { return append(head(3, len(s)), s...) }
func uintv(n int) []byte   { return head(0, n) }

// kv joins a key and a value.
func kv(k, v []byte) []byte { return append(append([]byte{}, k...), v...) }

// mapOf writes a definite-length map of already joined pairs.
func mapOf(pairs ...[]byte) []byte {
	out := head(5, len(pairs))
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

func arrayOf(items ...[]byte) []byte {
	out := head(4, len(items))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func asn1Unmarshal(b []byte, v any) ([]byte, error) { return asn1.Unmarshal(b, v) }

func derMarshal(v any) ([]byte, error) { return asn1.Marshal(v) }
