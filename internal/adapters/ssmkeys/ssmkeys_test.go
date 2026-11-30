package ssmkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func allTypes() []string {
	return []string{"ticket", "challenge", "device-ref", "apns-production", "apns-development"}
}

func TestKeysReturnsEverySymmetricKeyByKidFromTheRequestedPath(t *testing.T) {
	for _, typ := range []string{"ticket", "challenge", "device-ref"} {
		t.Run(typ, func(t *testing.T) {
			f := newFake(t)
			k1, v1 := symKey(1)
			k2, v2 := symKey(100)
			f.push(page("", secure(pname(typ, "20261201-1"), v1), secure(pname(typ, "20261215-2"), v2+"\n")))
			s := f.source(t, newEnv(defaultCreds), allTypes())

			got, err := s.Keys(context.Background(), typ)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 || !bytes.Equal(got["20261201-1"], k1) || !bytes.Equal(got["20261215-2"], k2) {
				t.Fatalf("keys by kid are wrong: %d entries", len(got))
			}
			reqs := f.requests()
			if len(reqs) != 1 || reqs[0].body.Path != testPrefix+"/"+typ {
				t.Fatalf("requests = %+v", reqs)
			}
			if reqs[0].body.NextToken != "" {
				t.Error("the first page carries a token")
			}
		})
	}
}

func TestKeysReturnsPEMBytesOfProviderKeyTypes(t *testing.T) {
	for _, typ := range []string{"apns-production", "apns-development"} {
		t.Run(typ, func(t *testing.T) {
			f := newFake(t)
			p := testPEM('P')
			f.push(page("", secure(pname(typ, "ABC123DEFG"), p)))
			s := f.source(t, newEnv(defaultCreds), allTypes())
			got, err := s.Keys(context.Background(), typ)
			if err != nil {
				t.Fatal(err)
			}
			if string(got["ABC123DEFG"]) != strings.TrimSpace(p) {
				t.Fatalf("PEM bytes differ: %q", got["ABC123DEFG"])
			}
		})
	}
}

func TestKeysFollowsNextTokenAcrossPagesAndSendsTheTokenBack(t *testing.T) {
	f := newFake(t)
	var want = map[string][]byte{}
	var pages []reply
	for i := 0; i < 4; i++ {
		k, v := symKey(byte(i * 10))
		kid := fmt.Sprintf("k%d", i)
		want[kid] = k
		next := fmt.Sprintf("token-%d", i+1)
		if i == 3 {
			next = ""
		}
		pages = append(pages, page(next, secure(pname("ticket", kid), v)))
	}
	pages[1] = page("token-2") // an empty page with a token is legal: "between zero and MaxResults"
	delete(want, "k1")
	f.push(pages...)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	got, err := s.Keys(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d keys, want %d", len(got), len(want))
	}
	for kid, k := range want {
		if !bytes.Equal(got[kid], k) {
			t.Errorf("kid %s differs", kid)
		}
	}
	reqs := f.requests()
	if len(reqs) != 4 {
		t.Fatalf("%d requests", len(reqs))
	}
	for i, r := range reqs {
		wantTok := ""
		if i > 0 {
			wantTok = fmt.Sprintf("token-%d", i)
		}
		if r.body.NextToken != wantTok {
			t.Errorf("request %d sent token %q, want %q", i, r.body.NextToken, wantTok)
		}
	}
}

func TestKeysReturnsFreshMapsAndHoldsNothingBetweenCalls(t *testing.T) {
	f := newFake(t)
	k, v := symKey(7)
	f.push(page("", secure(pname("ticket", "a"), v)), page("", secure(pname("ticket", "a"), v)))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	first, err := s.Keys(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	first["a"][0] ^= 0xff
	first["injected"] = []byte("x")
	second, err := s.Keys(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second["a"], k) || len(second) != 1 {
		t.Fatal("the second call is affected by changes to the first result")
	}
	if len(f.requests()) != 2 {
		t.Fatalf("two calls must make two reads, got %d requests (the adapter caches nothing)", len(f.requests()))
	}
}

func TestEmptyResultIsAnErrorDistinctFromATransportError(t *testing.T) {
	f := newFake(t)
	f.push(page(""))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	keys, err := s.Keys(context.Background(), "ticket")
	if keys != nil || !errors.Is(err, ErrNoKeys) {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	if errors.Is(err, ErrTransport) || errors.Is(err, ErrUnavailable) || Retryable(err) {
		t.Error("an empty result must not look like a transport failure")
	}
}

func TestEmptyPagesOnlyAlsoCountAsNoKeys(t *testing.T) {
	f := newFake(t)
	f.push(page("t1"), page(""))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("err = %v", err)
	}
}

func TestPlainStringParameterIsRefusedAndNamedByNameOnly(t *testing.T) {
	for _, typ := range []string{"String", "StringList", ""} {
		f := newFake(t)
		_, v := symKey(1)
		f.push(page("", param{Name: pname("ticket", "plain1"), Type: typ, Value: v}))
		s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
		keys, err := s.Keys(context.Background(), "ticket")
		if keys != nil || !errors.Is(err, ErrInsecureParameter) {
			t.Fatalf("type %q: keys=%v err=%v", typ, keys, err)
		}
		if !strings.Contains(err.Error(), pname("ticket", "plain1")) {
			t.Errorf("the error does not name the parameter: %v", err)
		}
		if strings.Contains(err.Error(), v) {
			t.Error("the error contains the parameter value")
		}
	}
}

func TestOneBadParameterFailsTheWholeCallAndReturnsNoKey(t *testing.T) {
	f := newFake(t)
	_, good := symKey(1)
	f.push(page("", secure(pname("ticket", "good"), good), secure(pname("ticket", "bad"), "not-base64")))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	keys, err := s.Keys(context.Background(), "ticket")
	if keys != nil || !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
}

func TestParameterNamesOutsideTheRequestedPathAreRefused(t *testing.T) {
	_, v := symKey(1)
	for label, n := range map[string]string{
		"nested element":          testPrefix + "/ticket/a/b",
		"the path itself":         testPrefix + "/ticket",
		"another key type":        testPrefix + "/challenge/a",
		"another app":             "/push-relay/otherapp/ticket/a",
		"dot dot":                 testPrefix + "/ticket/../challenge/a",
		"dot dot as the kid":      testPrefix + "/ticket/..",
		"kid too long":            testPrefix + "/ticket/0123456789abcdefg",
		"kid with a dot":          testPrefix + "/ticket/a.b",
		"kid with percent":        testPrefix + "/ticket/a%2Fb",
		"kid with a space":        testPrefix + "/ticket/a b",
		"empty kid":               testPrefix + "/ticket/",
		"different case of path":  "/Push-Relay/testapp/ticket/a",
		"prefix of the next type": testPrefix + "/tickets/a",
	} {
		t.Run(label, func(t *testing.T) {
			f := newFake(t)
			f.push(page("", secure(n, v)))
			s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
			keys, err := s.Keys(context.Background(), "ticket")
			if keys != nil || !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("keys=%v err=%v", keys, err)
			}
		})
	}
}

func TestDuplicateParameterNameIsRefused(t *testing.T) {
	f := newFake(t)
	_, v := symKey(1)
	f.push(page("", secure(pname("ticket", "a"), v), secure(pname("ticket", "a"), v)))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestOversizedResponseIsRefused(t *testing.T) {
	f := newFake(t)
	_, v := symKey(1)
	f.push(page("", secure(pname("ticket", "a"), v)))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithMaxResponseBytes(100))
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v", err)
	}
	// The same answer fits when the bound is big enough: the bound, not the answer, was the reason.
	f.push(page("", secure(pname("ticket", "a"), v)))
	s = f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithMaxResponseBytes(4096))
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatal(err)
	}
}

func TestResponseExactlyAtTheBoundIsAccepted(t *testing.T) {
	f := newFake(t)
	_, v := symKey(1)
	rep := page("", secure(pname("ticket", "a"), v))
	f.push(rep, rep)
	env := newEnv(defaultCreds)
	s := f.source(t, env, []string{"ticket"}, WithMaxResponseBytes(int64(len(rep.body))))
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	s = f.source(t, env, []string{"ticket"}, WithMaxResponseBytes(int64(len(rep.body)-1)))
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrLimit) {
		t.Fatalf("one byte over the bound: %v", err)
	}
}

func TestTooManyPagesAreRefusedAfterTheBoundedNumberOfRequests(t *testing.T) {
	f := newFake(t)
	for i := 0; i < 10; i++ {
		f.push(page(fmt.Sprintf("tok%d", i)))
	}
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithMaxPages(3))
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.requests()); n != 3 {
		t.Fatalf("%d requests, want exactly the bound of 3", n)
	}
}

func TestTooManyParametersAreRefused(t *testing.T) {
	f := newFake(t)
	_, v := symKey(1)
	f.push(page("", secure(pname("ticket", "a"), v), secure(pname("ticket", "b"), v), secure(pname("ticket", "c"), v)))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithMaxParameters(2))
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v", err)
	}
}

func TestRepeatedContinuationTokenIsRefused(t *testing.T) {
	f := newFake(t)
	f.push(page("same"), page("same"), page("same"))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("%d requests, want 2", n)
	}
}

func TestMalformedAnswersAreProtocolErrors(t *testing.T) {
	for label, body := range map[string]string{
		"not JSON":               "<html>",
		"truncated":              `{"Parameters":[{"Name":"` + testPrefix + `/ticket/a","Type":"SecureString","Value":"AAA`,
		"value is a number":      `{"Parameters":[{"Name":"` + testPrefix + `/ticket/a","Type":"SecureString","Value":12}]}`,
		"parameters is a string": `{"Parameters":"x"}`,
		"token with a newline":   `{"Parameters":[],"NextToken":"a\nb"}`,
		"token too long":         `{"Parameters":[],"NextToken":"` + strings.Repeat("a", 5000) + `"}`,
		"empty body":             ``,
	} {
		t.Run(label, func(t *testing.T) {
			f := newFake(t)
			f.push(reply{body: body})
			s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
			keys, err := s.Keys(context.Background(), "ticket")
			if keys != nil || !errors.Is(err, ErrProtocol) {
				t.Fatalf("keys=%v err=%v", keys, err)
			}
			if Retryable(err) {
				t.Error("a malformed answer must not be retryable")
			}
		})
	}
}

func TestUnexpectedContentTypeIsRefused(t *testing.T) {
	_, v := symKey(1)
	for _, ct := range []string{"text/html", "application/json", "application/x-amz-json-1.0", "text/plain; charset=utf-8"} {
		f := newFake(t)
		rep := page("", secure(pname("ticket", "a"), v))
		rep.ctype = ct
		f.push(rep)
		s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
		if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrProtocol) {
			t.Errorf("content type %q: err = %v", ct, err)
		}
	}
	// The documented type with a parameter and in another case is fine.
	f := newFake(t)
	rep := page("", secure(pname("ticket", "a"), v))
	rep.ctype = "Application/X-Amz-Json-1.1; charset=utf-8"
	f.push(rep)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	for _, status := range []int{301, 302, 307, 308} {
		f := newFake(t)
		f.push(reply{status: status, header: map[string]string{"Location": target.URL + "/steal"}})
		s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
		keys, err := s.Keys(context.Background(), "ticket")
		if keys != nil || !errors.Is(err, ErrProtocol) {
			t.Fatalf("status %d: keys=%v err=%v", status, keys, err)
		}
		if n := len(f.requests()); n != 1 {
			t.Errorf("status %d: %d requests to the original server", status, n)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("the redirect target was contacted")
	}
}

func TestServiceErrorsMapToTypedErrorsWithTheRightRetryability(t *testing.T) {
	tests := []struct {
		name      string
		rep       reply
		kind      *Error
		retryable bool
		code      string
	}{
		{"access denied", errReply(400, "AccessDeniedException"), ErrAccessDenied, false, "AccessDeniedException"},
		{"access denied 403 with namespace", errReply(403, "com.amazon.coral.service#AccessDeniedException"), ErrAccessDenied, false, "AccessDeniedException"},
		{"not authorized", errReply(401, "NotAuthorized"), ErrAccessDenied, false, "NotAuthorized"},
		{"expired token", errReply(400, "ExpiredTokenException"), ErrExpiredToken, true, "ExpiredTokenException"},
		{"expired token 403", errReply(403, "ExpiredTokenException"), ErrExpiredToken, true, "ExpiredTokenException"},
		{"throttling", errReply(400, "ThrottlingException"), ErrThrottled, true, "ThrottlingException"},
		{"throttling 429 without a code", reply{status: 429, body: "{}"}, ErrThrottled, true, ""},
		{"too many requests", errReply(429, "TooManyRequestsException"), ErrThrottled, true, "TooManyRequestsException"},
		{"internal error", errReply(500, "InternalServerError"), ErrUnavailable, true, "InternalServerError"},
		{"service unavailable", errReply(503, "ServiceUnavailable"), ErrUnavailable, true, "ServiceUnavailable"},
		{"5xx without a body", reply{status: 502, ctype: "text/html", body: "<html>bad gateway</html>"}, ErrUnavailable, true, ""},
		{"request timeout", errReply(408, "RequestTimeoutException"), ErrUnavailable, true, "RequestTimeoutException"},
		{"invalid kms key", errReply(400, "InvalidKeyId"), ErrKMSKey, false, "InvalidKeyId"},
		{"invalid next token", errReply(400, "InvalidNextToken"), ErrInvalidRequest, false, "InvalidNextToken"},
		{"validation", errReply(400, "ValidationException"), ErrInvalidRequest, false, "ValidationException"},
		{"unrecognized client", errReply(403, "UnrecognizedClientException"), ErrRejectedCredentials, false, "UnrecognizedClientException"},
		{"incomplete signature", errReply(403, "IncompleteSignature"), ErrRejectedCredentials, false, "IncompleteSignature"},
		{"invalid signature", errReply(403, "InvalidSignatureException"), ErrRejectedCredentials, false, "InvalidSignatureException"},
		{"code from the header", reply{status: 400, header: map[string]string{"X-Amzn-ErrorType": "ThrottlingException:http://internal.amazon.com/coral/"}, body: "{}"}, ErrThrottled, true, "ThrottlingException"},
		{"code field instead of __type", reply{status: 400, body: `{"code":"AccessDeniedException"}`}, ErrAccessDenied, false, "AccessDeniedException"},
		{"unknown 4xx", errReply(400, "SomethingNew"), ErrInvalidRequest, false, "SomethingNew"},
		{"unknown 403 stays a refusal", reply{status: 403, body: "nope"}, ErrAccessDenied, false, ""},
		{"hostile code is dropped", errReply(500, "Evil\nCode\x00"), ErrUnavailable, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t)
			f.push(tt.rep)
			s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
			keys, err := s.Keys(context.Background(), "ticket")
			if keys != nil {
				t.Fatal("keys returned with an error")
			}
			if !errors.Is(err, tt.kind) {
				t.Fatalf("err = %v, want kind %v", err, tt.kind.Kind)
			}
			if Retryable(err) != tt.retryable {
				t.Errorf("Retryable = %v, want %v", Retryable(err), tt.retryable)
			}
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("err is not an *Error: %v", err)
			}
			if e.Code != tt.code || e.Status != tt.rep.status {
				t.Errorf("code/status = %q/%d, want %q/%d", e.Code, e.Status, tt.code, tt.rep.status)
			}
			if strings.Contains(err.Error(), "SENTINEL-SERVICE-MESSAGE") {
				t.Error("the service's free-text message is echoed")
			}
		})
	}
}

func TestExpiredSessionTokenSucceedsOnTheNextCallWhenTheEnvironmentWasRefreshed(t *testing.T) {
	f := newFake(t)
	fresh := testCreds{"AKIDTESTFRESH000001", "TESTONLY-fresh-secret/0123456789abcdefghij", "TESTONLY-FRESH-SESSION-TOKEN-0123456789abcdef"}
	f.secrets[fresh.akid] = fresh
	env := newEnv(defaultCreds)
	_, v := symKey(3)
	f.push(errReply(400, "ExpiredTokenException"), page("", secure(pname("ticket", "a"), v)))
	s := f.source(t, env, []string{"ticket"})

	_, err := s.Keys(context.Background(), "ticket")
	if !errors.Is(err, ErrExpiredToken) || !Retryable(err) {
		t.Fatalf("first call: %v", err)
	}
	env.set(EnvAccessKeyID, fresh.akid)
	env.set(EnvSecretAccessKey, fresh.secret)
	env.set(EnvSessionToken, fresh.token)
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatalf("second call: %v", err)
	}
}

func TestCredentialsAreReadAtCallTime(t *testing.T) {
	f := newFake(t)
	second := testCreds{"AKIDTESTSECOND00002", "TESTONLY-second-secret/0123456789abcdefghij", "TESTONLY-SECOND-SESSION-TOKEN-0123456789abcdef"}
	f.secrets[second.akid] = second
	env := newEnv(defaultCreds)
	_, v := symKey(3)
	f.push(page("", secure(pname("ticket", "a"), v)), page("", secure(pname("ticket", "a"), v)))
	s := f.source(t, env, []string{"ticket"})

	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatal(err)
	}
	env.set(EnvAccessKeyID, second.akid)
	env.set(EnvSecretAccessKey, second.secret)
	env.set(EnvSessionToken, second.token)
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatal(err)
	}
	reqs := f.requests()
	if len(reqs) != 2 || reqs[0].akid != defaultCreds.akid || reqs[1].akid != second.akid {
		t.Fatalf("the second request was not signed with the new credentials: %+v", reqs)
	}
}

func TestMissingOrMalformedCredentialsNameTheVariableAndNeverItsValue(t *testing.T) {
	for _, varName := range []string{EnvAccessKeyID, EnvSecretAccessKey, EnvSessionToken} {
		t.Run(varName+" missing", func(t *testing.T) {
			f := newFake(t)
			env := newEnv(defaultCreds)
			env.unset(varName)
			s := f.source(t, env, []string{"ticket"})
			_, err := s.Keys(context.Background(), "ticket")
			if !errors.Is(err, ErrCredentials) || !strings.Contains(err.Error(), varName) || len(f.requests()) != 0 {
				t.Fatalf("err = %v, requests = %d", err, len(f.requests()))
			}
		})
		t.Run(varName+" empty", func(t *testing.T) {
			f := newFake(t)
			env := newEnv(defaultCreds)
			env.set(varName, "")
			s := f.source(t, env, []string{"ticket"})
			if _, err := s.Keys(context.Background(), "ticket"); !errors.Is(err, ErrCredentials) || !strings.Contains(err.Error(), varName) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run(varName+" malformed", func(t *testing.T) {
			f := newFake(t)
			env := newEnv(defaultCreds)
			const sentinel = "MALFORMED SENTINEL VALUE\nwith a newline"
			env.set(varName, sentinel)
			s := f.source(t, env, []string{"ticket"})
			_, err := s.Keys(context.Background(), "ticket")
			if !errors.Is(err, ErrCredentials) || !strings.Contains(err.Error(), varName) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), "SENTINEL") {
				t.Error("the error contains the malformed value")
			}
			if len(f.requests()) != 0 {
				t.Error("a request was made with malformed credentials")
			}
		})
	}
}

func TestRegionFromEnv(t *testing.T) {
	for _, tt := range []struct {
		in   string
		set  bool
		want bool
	}{
		{"eu-central-1", true, true}, {"eu-west-1", true, true}, {"us-gov-west-1", true, true}, {"cn-north-1", true, true},
		{"", true, false}, {"", false, false}, {"EU-CENTRAL-1", true, false}, {"eu-central", true, false},
		{"eu-central-1.evil.com/", true, false}, {"eu central 1", true, false},
	} {
		got, err := regionFrom(func(string) (string, bool) { return tt.in, tt.set })
		if (err == nil) != tt.want || (err == nil && got != tt.in) {
			t.Errorf("regionFrom(%q, set=%v) = %q, %v", tt.in, tt.set, got, err)
		}
	}
}

func TestContextCancelledBeforeTheCallMakesNoRequest(t *testing.T) {
	f := newFake(t)
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.Keys(ctx, "ticket")
	if !errors.Is(err, ErrCanceled) || !errors.Is(err, context.Canceled) || Retryable(err) {
		t.Fatalf("err = %v", err)
	}
	if len(f.requests()) != 0 {
		t.Error("a request was made")
	}
}

func TestContextCancelledDuringTheRequestEndsTheCall(t *testing.T) {
	f := newFake(t)
	f.push(reply{block: true})
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithTimeout(30*time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := s.Keys(ctx, "ticket")
	if !errors.Is(err, ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("the call did not end with the context")
	}
}

func TestOwnTimeoutEndsTheCallAsARetryableTransportError(t *testing.T) {
	f := newFake(t)
	f.push(reply{block: true})
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"}, WithTimeout(150*time.Millisecond))
	start := time.Now()
	_, err := s.Keys(context.Background(), "ticket")
	if !errors.Is(err, ErrTransport) || !Retryable(err) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("the timeout did not apply")
	}
}

func TestAServerWithAnUntrustedCertificateIsRefused(t *testing.T) {
	f := newFake(t)
	f.push(page(""))
	// The source trusts no test root, so the fake's certificate is unknown to it.
	s, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentialsFrom(newEnv(defaultCreds).lookup)},
		WithTestEndpoint(f.srv.URL, nil))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Keys(context.Background(), "ticket")
	if err == nil || errors.Is(err, ErrNoKeys) {
		t.Fatalf("err = %v", err)
	}
	if len(f.requests()) != 0 {
		t.Error("the request reached the server although its certificate is not trusted")
	}
}

func TestPlainHTTPAndOldTLSAreNotUsed(t *testing.T) {
	if _, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()},
		WithTestEndpoint("http://127.0.0.1:1", nil)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("http endpoint: %v", err)
	}
	s, err := New(Config{Region: testRegion, PathPrefix: testPrefix, KeyTypes: []string{"ticket"}, Credentials: NewEnvCredentials()})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := s.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", s.client.Transport)
	}
	if tr.TLSClientConfig.MinVersion < 0x0303 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression {
		t.Errorf("transport settings: %+v", tr.TLSClientConfig)
	}
	if s.client.CheckRedirect == nil || s.client.Timeout <= 0 {
		t.Error("redirects or timeout are not configured")
	}
}

func TestEveryRequestIsSignedAndCarriesTheDocumentedShape(t *testing.T) {
	// The fake rejects (and the test fails on) any request whose signature,
	// target, content type, body fields or signed header set is wrong; this test
	// only makes sure that happy requests really went through that check.
	f := newFake(t)
	_, v := symKey(1)
	f.push(page("n1", secure(pname("ticket", "a"), v)), page("", secure(pname("ticket", "b"), v)))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	if _, err := s.Keys(context.Background(), "ticket"); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.requests() {
		if r.httpPath != "/" || r.method != "POST" || r.akid != testAccessKeyID || !strings.HasPrefix(r.auth, "AWS4-HMAC-SHA256 Credential="+testAccessKeyID+"/") {
			t.Errorf("request = %+v", r)
		}
		if !r.body.WithDecryption || r.body.Recursive || r.body.MaxResults != 10 {
			t.Errorf("body = %+v", r.body)
		}
	}
}

func TestADeliberatelyWrongSignatureIsRejectedByTheFake(t *testing.T) {
	// A control for the fake: a signing bug must fail the adapter tests.
	f := newFake(t)
	bad := testCreds{testAccessKeyID, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEWRONG", testToken}
	f.push(page(""))
	s := f.source(t, newEnv(bad), []string{"ticket"})
	// The fake reports the failure through t.Errorf; run it on a throw-away T.
	f.expectFailures()
	_, err := s.Keys(context.Background(), "ticket")
	if !errors.Is(err, ErrRejectedCredentials) {
		t.Fatalf("err = %v", err)
	}
	if f.failures() == 0 {
		t.Fatal("the fake accepted a request signed with the wrong secret")
	}
}

func TestSignedRequestUsesTheInjectedClock(t *testing.T) {
	f := newFake(t)
	f.push(page(""))
	s := f.source(t, newEnv(defaultCreds), []string{"ticket"})
	s.now = func() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) }
	f.expectFailures()
	_, _ = s.Keys(context.Background(), "ticket")
	if f.failures() == 0 {
		t.Fatal("the fake did not notice a signature date far from now: the date is not checked")
	}
}
