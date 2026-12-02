package awsrotate

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// EdgeUser manages the access keys of the edge credential's IAM user through the IAM
// Query API. It implements rotationports.AccessKeys and rotationports.AccessKeyWriter.
// The rotation role may touch the keys of this one user and nothing else in IAM.
type EdgeUser struct {
	c    *Client
	user string
}

var (
	_ rotationports.AccessKeys      = (*EdgeUser)(nil)
	_ rotationports.AccessKeyWriter = (*EdgeUser)(nil)
)

var userNamePattern = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)

// NewEdgeUser returns the adapter for the user named user ("PREFIX-APP-edge").
func NewEdgeUser(c *Client, user string) (*EdgeUser, error) {
	if c == nil || !userNamePattern.MatchString(user) {
		return nil, &Error{Op: "config", Detail: "the edge user name is not valid"}
	}
	return &EdgeUser{c: c, user: user}, nil
}

const iamVersion = "2010-05-08"

// query calls an action on the edge user.
func (e *EdgeUser) query(ctx context.Context, op string, params url.Values) (answer, error) {
	params.Set("UserName", e.user)
	return e.queryNoUser(ctx, op, params)
}

type keyMetadata struct {
	AccessKeyID string    `xml:"AccessKeyId"`
	Status      string    `xml:"Status"`
	CreateDate  time.Time `xml:"CreateDate"`
}

// List returns the user's access keys with their fingerprints.
func (e *EdgeUser) List(ctx context.Context) ([]rotation.EdgeKey, error) {
	a, err := e.query(ctx, "ListAccessKeys", url.Values{})
	if err != nil {
		return nil, err
	}
	var doc struct {
		Members     []keyMetadata `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
		IsTruncated bool          `xml:"ListAccessKeysResult>IsTruncated"`
	}
	if err := xml.Unmarshal(a.body, &doc); err != nil {
		return nil, &Error{Op: "iam ListAccessKeys", Status: a.status, Detail: "the answer is not the expected XML"}
	}
	if doc.IsTruncated {
		return nil, &Error{Op: "iam ListAccessKeys", Status: a.status, Detail: "the answer is truncated"}
	}
	keys := make([]rotation.EdgeKey, 0, len(doc.Members))
	for _, m := range doc.Members {
		if !accessKeyIDPattern.MatchString(m.AccessKeyID) || m.CreateDate.IsZero() || (m.Status != "Active" && m.Status != "Inactive") {
			return nil, &Error{Op: "iam ListAccessKeys", Status: a.status, Detail: "a key has an unexpected id, status or date"}
		}
		keys = append(keys, rotation.EdgeKey{
			ID:          m.AccessKeyID,
			Fingerprint: rotation.Fingerprint(m.AccessKeyID),
			Active:      m.Status == "Active",
			Created:     m.CreateDate.UTC(),
		})
	}
	return keys, nil
}

// LastUsed returns when the key was last used. A key that was never used has no date.
func (e *EdgeUser) LastUsed(ctx context.Context, id string) (time.Time, bool, error) {
	if !accessKeyIDPattern.MatchString(id) {
		return time.Time{}, false, &Error{Op: "iam GetAccessKeyLastUsed", Detail: "the key id is not valid"}
	}
	// GetAccessKeyLastUsed takes the key id only, no UserName.
	params := url.Values{"AccessKeyId": {id}}
	a, err := e.queryNoUser(ctx, "GetAccessKeyLastUsed", params)
	if err != nil {
		return time.Time{}, false, err
	}
	var doc struct {
		LastUsed string `xml:"GetAccessKeyLastUsedResult>AccessKeyLastUsed>LastUsedDate"`
	}
	if err := xml.Unmarshal(a.body, &doc); err != nil {
		return time.Time{}, false, &Error{Op: "iam GetAccessKeyLastUsed", Status: a.status, Detail: "the answer is not the expected XML"}
	}
	if doc.LastUsed == "" {
		return time.Time{}, false, nil
	}
	at, err := time.Parse(time.RFC3339, doc.LastUsed)
	if err != nil {
		return time.Time{}, false, &Error{Op: "iam GetAccessKeyLastUsed", Status: a.status, Detail: "the date is not RFC 3339"}
	}
	return at.UTC(), true, nil
}

func (e *EdgeUser) queryNoUser(ctx context.Context, op string, params url.Values) (answer, error) {
	params.Set("Action", op)
	params.Set("Version", iamVersion)
	body := []byte(params.Encode())
	a, err := e.c.do(ctx, call{
		op: "iam " + op, service: "iam", region: "us-east-1", method: http.MethodPost, path: "/",
		headers: map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
		body:    body,
	})
	if err != nil {
		return answer{}, err
	}
	if !ok(a.status) {
		defer wipe(a.body)
		return answer{}, failure("iam "+op, a)
	}
	return a, nil
}

// Create makes a new access key. The secret is copied into a fresh buffer that the
// caller wipes; the response buffer is wiped here.
func (e *EdgeUser) Create(ctx context.Context) (rotationports.NewKey, error) {
	a, err := e.query(ctx, "CreateAccessKey", url.Values{})
	if err != nil {
		return rotationports.NewKey{}, err
	}
	defer wipe(a.body)
	var doc struct {
		ID         string    `xml:"CreateAccessKeyResult>AccessKey>AccessKeyId"`
		Secret     []byte    `xml:"CreateAccessKeyResult>AccessKey>SecretAccessKey"`
		CreateDate time.Time `xml:"CreateAccessKeyResult>AccessKey>CreateDate"`
	}
	if err := xml.Unmarshal(a.body, &doc); err != nil {
		wipe(doc.Secret)
		return rotationports.NewKey{}, &Error{Op: "iam CreateAccessKey", Status: a.status, Detail: "the answer is not the expected XML"}
	}
	if !accessKeyIDPattern.MatchString(doc.ID) || !secretKeyPattern.Match(doc.Secret) || doc.CreateDate.IsZero() {
		wipe(doc.Secret)
		// The key may exist although its answer is unusable; the next run sees two
		// keys with the old one in use, and deletes the new one.
		return rotationports.NewKey{}, &Error{Op: "iam CreateAccessKey", Status: a.status, Detail: "the answer lacks a valid key"}
	}
	return rotationports.NewKey{ID: doc.ID, Secret: doc.Secret, Created: doc.CreateDate.UTC()}, nil
}

// SetActive switches a key on or off.
func (e *EdgeUser) SetActive(ctx context.Context, id string, active bool) error {
	if !accessKeyIDPattern.MatchString(id) {
		return &Error{Op: "iam UpdateAccessKey", Detail: "the key id is not valid"}
	}
	status := "Inactive"
	if active {
		status = "Active"
	}
	a, err := e.query(ctx, "UpdateAccessKey", url.Values{"AccessKeyId": {id}, "Status": {status}})
	if err != nil {
		return err
	}
	wipe(a.body)
	return nil
}

// Delete deletes a key. A key that does not exist counts as deleted.
func (e *EdgeUser) Delete(ctx context.Context, id string) error {
	if !accessKeyIDPattern.MatchString(id) {
		return &Error{Op: "iam DeleteAccessKey", Detail: "the key id is not valid"}
	}
	a, err := e.query(ctx, "DeleteAccessKey", url.Values{"AccessKeyId": {id}})
	if HasCode(err, "NoSuchEntity") {
		return nil
	}
	if err != nil {
		return err
	}
	wipe(a.body)
	return nil
}
