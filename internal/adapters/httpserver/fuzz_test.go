package httpserver_test

// Fuzz target for the body handling of the handlers. `go test` runs the seeds; to fuzz for real:
//
//	go test ./internal/adapters/httpserver -run '^$' -fuzz '^FuzzHandlerBodies$' -fuzztime 60s
//
// Properties: no input panics or escapes as a 5xx; a body over its route's cap never reaches a
// use case; every answer is either a bodiless transport refusal or one JSON object, and carries the
// response headers.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lukislp/push-relay/internal/adapters/httpserver"
)

func FuzzHandlerBodies(f *testing.F) {
	for _, seed := range []struct {
		route       uint8
		contentType string
		body        []byte
	}{
		{0, "application/json", nil},
		{0, "application/json", []byte("{}")},
		{1, "application/json", []byte(`{"challenge":"c1.k1.AAAA.BBBB","request":"AA","attestation":"AA"}`)},
		{2, "application/json", []byte(`{"v":1}`)},
		{2, "text/plain", []byte(`{}`)},
		{2, "application/json; charset=utf-8", bytes.Repeat([]byte("a"), 9000)},
		{1, "application/json", bytes.Repeat([]byte(" "), 16385)},
		{3, "", nil},
		{4, "", nil},
	} {
		f.Add(seed.route, seed.contentType, seed.body)
	}
	paths := []string{"/v1/challenge", "/v1/register", "/v1/push", "/healthz", "/v1/apps/example-app", "/v1/other"}
	caps := map[string]int{"/v1/challenge": 1024, "/v1/register": 16384, "/v1/push": 8192}

	f.Fuzz(func(t *testing.T, route uint8, contentType string, body []byte) {
		s := newStub()
		h, err := httpserver.Handler(httpserver.GroupAll, s.deps())
		if err != nil {
			t.Fatal(err)
		}
		path := paths[int(route)%len(paths)]
		method := http.MethodPost
		if path == "/healthz" || path == "/v1/apps/example-app" {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code >= 500 {
			t.Fatalf("status %d for %s", rec.Code, path)
		}
		if limit, ok := caps[path]; ok && len(body) > limit && s.calls != 0 {
			t.Fatalf("a body of %d bytes (cap %d) reached a use case", len(body), limit)
		}
		for _, k := range []string{"Cache-Control", "X-Content-Type-Options"} {
			if rec.Header().Get(k) == "" {
				t.Fatalf("header %s missing", k)
			}
		}
		if rec.Body.Len() == 0 {
			// A transport refusal: a real status, no body.
			switch rec.Code {
			case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUnsupportedMediaType:
			default:
				t.Fatalf("an empty answer with status %d", rec.Code)
			}
			return
		}
		if rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("Content-Type %q on an answer with a body", rec.Header().Get("Content-Type"))
		}
		var obj map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil {
			t.Fatalf("answer is not a JSON object: %q", rec.Body)
		}
	})
}
