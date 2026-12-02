package sigv4

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The credentials are AWS's public documentation placeholders (TEST ONLY).
// They are not real and are published in AWS's own SigV4 documentation and
// test suite.
var awsExample = Credentials{ //nolint:gosec // G101: the placeholders printed in the AWS documentation, TEST ONLY
	AccessKeyID:     "AKIDEXAMPLE",
	SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
}

// suiteTime is the time of the aws-sig-v4-test-suite requests and of the IAM
// ListUsers example: 2015-08-30T12:36:00Z.
var suiteTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

// The vectors below are the ones edge/test/sigv4.test.ts pins the TypeScript
// signer to: the requests get-vanilla, post-vanilla and
// post-x-www-form-urlencoded of AWS's aws-sig-v4-test-suite, and the IAM
// ListUsers example of the (now archived) "Signature Version 4 signing
// process" pages of the AWS General Reference. The inputs and the expected
// Authorization headers are copied from that file; the Go signer must agree
// with the TypeScript signer byte for byte.
func TestSignAgreesWithTheTypeScriptVectors(t *testing.T) {
	tests := []struct {
		name    string
		req     Request
		service string
		want    string
	}{
		{
			name:    "get-vanilla",
			req:     Request{Method: "GET", Host: "example.amazonaws.com", Path: "/"},
			service: "service",
			want:    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name:    "post-vanilla",
			req:     Request{Method: "POST", Host: "example.amazonaws.com", Path: "/"},
			service: "service",
			want:    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
		},
		{
			name: "post-x-www-form-urlencoded",
			req: Request{
				Method: "POST", Host: "example.amazonaws.com", Path: "/",
				Headers: map[string]string{"content-type": "application/x-www-form-urlencoded"},
				Body:    []byte("Param1=value1"),
			},
			service: "service",
			want:    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
		},
		{
			name: "IAM ListUsers (sorted query string, content-type header)",
			req: Request{
				Method: "GET", Host: "iam.amazonaws.com", Path: "/",
				Query:   url.Values{"Version": {"2010-05-08"}, "Action": {"ListUsers"}},
				Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
			},
			service: "iam",
			want:    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Sign(tt.req, Scope{Region: "us-east-1", Service: tt.service, Time: suiteTime}, awsExample)
			if err != nil {
				t.Fatal(err)
			}
			if got.Authorization != tt.want {
				t.Errorf("Authorization mismatch\n got: %s\nwant: %s", got.Authorization, tt.want)
			}
		})
	}
}

// The IAM ListUsers example of the signing documentation, step by step: the
// canonical request, its hash, the string to sign and the signing key, so that a
// bug in one step is found at that step and not only in the final signature.
func TestIAMListUsersWorkedExampleStepByStep(t *testing.T) {
	headers := map[string]string{
		"content-type": "application/x-www-form-urlencoded; charset=utf-8",
		"host":         "iam.amazonaws.com",
		"x-amz-date":   "20150830T123600Z",
	}
	query := url.Values{"Action": {"ListUsers"}, "Version": {"2010-05-08"}}
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	canonical, signed := CanonicalRequest("GET", "/", query, headers, emptyHash)
	wantCanonical := "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\n" +
		"content-type;host;x-amz-date\n" + emptyHash
	if canonical != wantCanonical {
		t.Fatalf("canonical request:\n%q\nwant\n%q", canonical, wantCanonical)
	}
	if signed != "content-type;host;x-amz-date" {
		t.Errorf("signed headers = %q", signed)
	}
	sts := StringToSign("20150830T123600Z", "20150830/us-east-1/iam/aws4_request", canonical)
	wantSTS := "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n" +
		"f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if sts != wantSTS {
		t.Errorf("string to sign:\n%s\nwant\n%s", sts, wantSTS)
	}
	key := SigningKey(awsExample.SecretAccessKey, "20150830", "us-east-1", "iam")
	if got := fmt.Sprintf("%x", key); got != "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9" {
		t.Errorf("signing key = %s", got)
	}
}

// The function URL case of edge/test/sigv4.test.ts: a session token, the
// payload hash header, a custom header; the TypeScript test pins the date, the
// token, the content hash and the credential scope and signed header list.
func TestSignSessionTokenAndContentHashAgreeWithTypeScript(t *testing.T) {
	creds := awsExample
	creds.SessionToken = "token"
	got, err := Sign(Request{
		Method: "POST", Host: "abc123.lambda-url.eu-central-1.on.aws", Path: "/v1/push",
		Headers:             map[string]string{"content-type": "application/json", "relay-signature": "sig"},
		Body:                []byte(`{"a":1}`),
		ContentSHA256Header: true,
	}, Scope{Region: "us-east-1", Service: "lambda", Time: suiteTime}, creds)
	if err != nil {
		t.Fatal(err)
	}
	if got.AmzDate != "20150830T123600Z" || got.Headers["x-amz-date"] != "20150830T123600Z" {
		t.Errorf("date = %q", got.AmzDate)
	}
	if got.Headers["x-amz-security-token"] != "token" {
		t.Error("the session token is not sent")
	}
	if got.Headers["x-amz-content-sha256"] != "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862" {
		t.Errorf("content hash = %q", got.Headers["x-amz-content-sha256"])
	}
	if !strings.Contains(got.Authorization, "Credential=AKIDEXAMPLE/20150830/us-east-1/lambda/aws4_request") {
		t.Errorf("scope in %q", got.Authorization)
	}
	if want := "SignedHeaders=content-type;host;relay-signature;x-amz-content-sha256;x-amz-date;x-amz-security-token"; !strings.Contains(got.Authorization, want) {
		t.Errorf("signed headers: want %q in %q", want, got.Authorization)
	}
}

func TestSignatureChangesWhenAnySignedInputChanges(t *testing.T) {
	base := Request{Method: "POST", Host: "ssm.eu-central-1.amazonaws.com", Path: "/", Body: []byte("one"),
		Headers: map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParametersByPath"}}
	scope := Scope{Region: "eu-central-1", Service: "ssm", Time: suiteTime}
	creds := awsExample
	creds.SessionToken = "tok"
	ref, err := Sign(base, scope, creds)
	if err != nil {
		t.Fatal(err)
	}
	mutate := map[string]func(*Request, *Scope, *Credentials){
		"body": func(r *Request, _ *Scope, _ *Credentials) { r.Body = []byte("two") },
		"host": func(r *Request, _ *Scope, _ *Credentials) { r.Host = "ssm.eu-west-1.amazonaws.com" },
		"target": func(r *Request, _ *Scope, _ *Credentials) {
			r.Headers = map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.Other"}
		},
		"region":  func(_ *Request, s *Scope, _ *Credentials) { s.Region = "eu-west-1" },
		"time":    func(_ *Request, s *Scope, _ *Credentials) { s.Time = s.Time.Add(time.Second) },
		"secret":  func(_ *Request, _ *Scope, c *Credentials) { c.SecretAccessKey += "x" },
		"token":   func(_ *Request, _ *Scope, c *Credentials) { c.SessionToken = "other" },
		"method":  func(r *Request, _ *Scope, _ *Credentials) { r.Method = "PUT" },
		"service": func(_ *Request, s *Scope, _ *Credentials) { s.Service = "ssm2" },
	}
	for name, f := range mutate {
		r, s, c := base, scope, creds
		r.Headers = map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.GetParametersByPath"}
		f(&r, &s, &c)
		got, err := Sign(r, s, c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Authorization == ref.Authorization {
			t.Errorf("changing %s does not change the signature", name)
		}
	}
}

func TestSignRefusesInputThatCouldInjectHeadersOrEscapeTheScope(t *testing.T) {
	scope := Scope{Region: "eu-central-1", Service: "ssm", Time: suiteTime}
	good := Request{Method: "POST", Host: "ssm.eu-central-1.amazonaws.com", Path: "/"}
	bad := map[string]func(*Request, *Scope, *Credentials){
		"newline in header value": func(r *Request, _ *Scope, _ *Credentials) { r.Headers = map[string]string{"x-amz-target": "a\nb"} },
		"newline in token":        func(_ *Request, _ *Scope, c *Credentials) { c.SessionToken = "a\r\nb" },
		"slash in access key id":  func(_ *Request, _ *Scope, c *Credentials) { c.AccessKeyID = "A/B" },
		"slash in region":         func(_ *Request, s *Scope, _ *Credentials) { s.Region = "eu/../x" },
		"upper-case region":       func(_ *Request, s *Scope, _ *Credentials) { s.Region = "EU" },
		"caller sets host":        func(r *Request, _ *Scope, _ *Credentials) { r.Headers = map[string]string{"Host": "evil"} },
		"caller sets date":        func(r *Request, _ *Scope, _ *Credentials) { r.Headers = map[string]string{"x-amz-date": "x"} },
		"caller sets token":       func(r *Request, _ *Scope, _ *Credentials) { r.Headers = map[string]string{"X-Amz-Security-Token": "x"} },
		"caller sets auth":        func(r *Request, _ *Scope, _ *Credentials) { r.Headers = map[string]string{"authorization": "x"} },
		"no secret":               func(_ *Request, _ *Scope, c *Credentials) { c.SecretAccessKey = "" },
		"lower-case method":       func(r *Request, _ *Scope, _ *Credentials) { r.Method = "post" },
		"zero time":               func(_ *Request, s *Scope, _ *Credentials) { s.Time = time.Time{} },
		"relative path":           func(r *Request, _ *Scope, _ *Credentials) { r.Path = "x" },
	}
	for name, f := range bad {
		r, s, c := good, scope, awsExample
		f(&r, &s, &c)
		_, err := Sign(r, s, c)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestCredentialsNeverPrintTheirSecrets(t *testing.T) {
	c := Credentials{AccessKeyID: "AKIDSENTINEL", SecretAccessKey: "SECRETSENTINEL", SessionToken: "TOKENSENTINEL"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for _, arg := range []any{c, &c, []Credentials{c}, map[string]Credentials{"k": c}} {
			out := fmt.Sprintf(verb, arg)
			for _, s := range []string{"AKIDSENTINEL", "SECRETSENTINEL", "TOKENSENTINEL"} {
				if strings.Contains(out, s) {
					t.Errorf("%s of %T leaks %s", verb, arg, s)
				}
			}
		}
	}
}

func TestCanonicalPathEncodesEverySegmentAgain(t *testing.T) {
	for in, want := range map[string]string{
		"":          "/",
		"/":         "/",
		"/a/b":      "/a/b",
		"/a%20b":    "/a%2520b", // the on-wire %20 is encoded a second time
		"/a b":      "/a%20b",
		"/~-._":     "/~-._",
		"/a//b":     "/a//b",
		"/ü":        "/%C3%BC",
		"/a/b/":     "/a/b/",
		"/!'()*":    "/%21%27%28%29%2A",
		"/a+b=c&d":  "/a%2Bb%3Dc%26d",
		"/%2F":      "/%252F",
		"/a/../b/.": "/a/../b/.",
	} {
		if got := canonicalPath(in); got != want {
			t.Errorf("canonicalPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalQuerySortsAfterEncoding(t *testing.T) {
	q := url.Values{"b": {"2", "1"}, "a b": {"x y"}, "A": {"~"}}
	got := canonicalQuery(q)
	want := "A=~&a%20b=x%20y&b=1&b=2"
	if got != want {
		t.Errorf("canonicalQuery = %q, want %q", got, want)
	}
}

func FuzzCanonicalization(f *testing.F) {
	f.Add("/a b", "k", "v", "x  y")
	f.Add("", "", "", "")
	f.Fuzz(func(t *testing.T, path, name, value, header string) {
		if path != "" && path[0] != '/' {
			path = "/" + path // Sign refuses relative paths; the helpers are only reached with absolute ones
		}
		p := canonicalPath(path)
		if !strings.HasPrefix(p, "/") {
			t.Fatalf("canonical path %q does not start with /", p)
		}
		q := canonicalQuery(url.Values{name: {value}})
		if strings.ContainsAny(q, " \n\r") {
			t.Fatalf("canonical query %q has an unencoded separator", q)
		}
		c, _ := CanonicalRequest("POST", path, nil, map[string]string{"host": "h", "x-test": header}, "h")
		if strings.Count(c, "\n") < 5 {
			t.Fatalf("canonical request has too few lines: %q", c)
		}
	})
}
