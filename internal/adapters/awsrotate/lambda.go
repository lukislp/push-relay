package awsrotate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/lukislp/push-relay/internal/rotationports"
)

// Functions lists the relay's function URLs (register and push, in every region) with
// lambda:GetFunctionUrlConfig, and proves a new edge key against them: a GET /healthz
// signed with that key, as the edge signs its calls. It implements
// rotationports.Endpoints and rotationports.DirectProber.
type Functions struct {
	c       *Client
	prefix  string
	regions []string
}

var (
	_ rotationports.Endpoints    = (*Functions)(nil)
	_ rotationports.DirectProber = (*Functions)(nil)
)

// FunctionRoles are the two functions of an instance.
var FunctionRoles = []string{"register", "push"}

// NewFunctions returns the adapter for the functions "<namePrefix>-<role>" (for
// example "push-relay-studyatrium-push") in each region.
func NewFunctions(c *Client, namePrefix string, regions []string) (*Functions, error) {
	if c == nil || !userNamePattern.MatchString(namePrefix) || len(regions) == 0 {
		return nil, &Error{Op: "config", Detail: "the function name prefix or the regions are not valid"}
	}
	for _, r := range regions {
		if !validRegion(r) {
			return nil, &Error{Op: "config", Detail: "a region is not valid"}
		}
	}
	return &Functions{c: c, prefix: namePrefix, regions: append([]string(nil), regions...)}, nil
}

// List returns every function URL. A function whose URL does not use IAM
// authentication is an error: proving a key against it would prove nothing.
func (f *Functions) List(ctx context.Context) ([]rotationports.Endpoint, error) {
	var out []rotationports.Endpoint
	for _, region := range f.regions {
		for _, role := range FunctionRoles {
			name := f.prefix + "-" + role
			a, err := f.c.do(ctx, call{
				op: "lambda GetFunctionUrlConfig", service: "lambda", region: region, method: http.MethodGet,
				path: "/2021-10-31/functions/" + url.PathEscape(name) + "/url",
			})
			if err != nil {
				return nil, err
			}
			if !ok(a.status) {
				return nil, failure("lambda GetFunctionUrlConfig", a)
			}
			var doc struct {
				FunctionURL string `json:"FunctionUrl"`
				AuthType    string `json:"AuthType"`
			}
			if err := json.Unmarshal(a.body, &doc); err != nil {
				return nil, &Error{Op: "lambda GetFunctionUrlConfig", Status: a.status, Detail: "the answer is not the expected JSON"}
			}
			if doc.AuthType != "AWS_IAM" {
				return nil, &Error{Op: "lambda GetFunctionUrlConfig", Status: a.status, Detail: "the function URL does not use IAM authentication"}
			}
			u, err := url.Parse(doc.FunctionURL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || (!f.c.testMode && !strings.HasSuffix(u.Hostname(), ".on.aws")) {
				return nil, &Error{Op: "lambda GetFunctionUrlConfig", Status: a.status, Detail: "the function URL is not an https function URL"}
			}
			out = append(out, rotationports.Endpoint{Region: region, Role: role, URL: strings.TrimRight(doc.FunctionURL, "/")})
		}
	}
	return out, nil
}

// Prove sends GET /healthz to the endpoint, signed with the new key (long-term
// credentials, no session token), and expects 2xx. A 403 is
// rotationports.ErrForbidden: the signature was refused, possibly only not yet.
func (f *Functions) Prove(ctx context.Context, ep rotationports.Endpoint, key rotationports.NewKey) error {
	if !validRegion(ep.Region) {
		return &Error{Op: "prove", Detail: "the region is not valid"}
	}
	creds := Credentials{AccessKeyID: key.ID, SecretAccessKey: string(key.Secret)}
	a, err := f.c.do(ctx, call{
		op: "prove " + ep.Region + " " + ep.Role, service: "lambda", region: ep.Region, method: http.MethodGet,
		rawURL: ep.URL + "/healthz", creds: &creds,
	})
	if err != nil {
		return err
	}
	wipe(a.body)
	switch {
	case ok(a.status):
		return nil
	case a.status == http.StatusForbidden:
		return rotationports.ErrForbidden
	}
	return &Error{Op: "prove " + ep.Region + " " + ep.Role, Status: a.status}
}
