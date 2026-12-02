package awsrotate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// KeyStore stages and retires relay keys in Parameter Store under
// "<path>/<key type>/<kid>". It implements rotationports.KeyMetadata (from
// DescribeParameters: names only, never a value) and rotationports.KeyWriter.
type KeyStore struct {
	c    *Client
	path string
}

var (
	_ rotationports.KeyMetadata = (*KeyStore)(nil)
	_ rotationports.KeyWriter   = (*KeyStore)(nil)
)

var (
	keyPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){1,10}$`)
	kidPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,16}$`)
)

// NewKeyStore returns the adapter for the app's key path, for example
// "/push-relay/studyatrium".
func NewKeyStore(c *Client, path string) (*KeyStore, error) {
	if c == nil || !keyPathPattern.MatchString(path) {
		return nil, &Error{Op: "config", Detail: "the key path is not valid"}
	}
	return &KeyStore{c: c, path: path}, nil
}

const (
	ssmContentType = "application/x-amz-json-1.1"
	// describePageSize is the largest MaxResults DescribeParameters accepts.
	describePageSize = 50
	// maxPages bounds one listing; the relay accepts at most 50 parameters per type.
	maxPages = 5
)

func (s *KeyStore) call(ctx context.Context, region, op string, body []byte) (answer, error) {
	if !validRegion(region) {
		return answer{}, &Error{Op: "ssm " + op, Detail: "the region is not valid"}
	}
	a, err := s.c.do(ctx, call{
		op: "ssm " + op, service: "ssm", region: region, method: http.MethodPost, path: "/",
		headers: map[string]string{"content-type": ssmContentType, "x-amz-target": "AmazonSSM." + op},
		body:    body,
	})
	if err != nil {
		return answer{}, err
	}
	if !ok(a.status) {
		return answer{}, failure("ssm "+op, a)
	}
	return a, nil
}

func validType(t rotation.KeyType) bool {
	for _, k := range rotation.KeyTypes {
		if k == t {
			return true
		}
	}
	return false
}

// Kids lists the kids of one key type in one region.
func (s *KeyStore) Kids(ctx context.Context, region string, keyType rotation.KeyType) ([]string, error) {
	if !validType(keyType) {
		return nil, &Error{Op: "ssm DescribeParameters", Detail: "not a rotated key type"}
	}
	dir := s.path + "/" + string(keyType)
	type filter struct {
		Key    string   `json:"Key"`
		Option string   `json:"Option"`
		Values []string `json:"Values"`
	}
	type request struct {
		ParameterFilters []filter `json:"ParameterFilters"`
		MaxResults       int      `json:"MaxResults"`
		NextToken        string   `json:"NextToken,omitempty"`
	}
	var kids []string
	token := ""
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, &Error{Op: "ssm DescribeParameters", Detail: "too many pages"}
		}
		body, err := json.Marshal(request{
			ParameterFilters: []filter{{Key: "Path", Option: "OneLevel", Values: []string{dir}}},
			MaxResults:       describePageSize,
			NextToken:        token,
		})
		if err != nil {
			return nil, &Error{Op: "ssm DescribeParameters", Detail: "the request cannot be built"}
		}
		a, err := s.call(ctx, region, "DescribeParameters", body)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Parameters []struct {
				Name string `json:"Name"`
				Type string `json:"Type"`
			} `json:"Parameters"`
			NextToken string `json:"NextToken"`
		}
		if err := json.Unmarshal(a.body, &doc); err != nil {
			return nil, &Error{Op: "ssm DescribeParameters", Status: a.status, Detail: "the answer is not the expected JSON"}
		}
		for _, p := range doc.Parameters {
			kid, found := strings.CutPrefix(p.Name, dir+"/")
			if !found || !kidPattern.MatchString(kid) {
				return nil, &Error{Op: "ssm DescribeParameters", Status: a.status, Detail: "a parameter name is not <path>/<type>/<kid>"}
			}
			if p.Type != "SecureString" {
				return nil, &Error{Op: "ssm DescribeParameters", Status: a.status, Detail: fmt.Sprintf("%s kid %s is not a SecureString", keyType, kid)}
			}
			kids = append(kids, kid)
		}
		if doc.NextToken == "" {
			return kids, nil
		}
		if doc.NextToken == token {
			return nil, &Error{Op: "ssm DescribeParameters", Status: a.status, Detail: "the service repeated a continuation token"}
		}
		token = doc.NextToken
	}
}

func (s *KeyStore) name(keyType rotation.KeyType, kid string) (string, bool) {
	if !validType(keyType) || !kidPattern.MatchString(kid) {
		return "", false
	}
	return s.path + "/" + string(keyType) + "/" + kid, true
}

// PutKey writes a SecureString under a new name and never overwrites: an existing
// name is rotationports.ErrKeyExists. value is the stored text (standard base64 of 32
// bytes); the request body that carries it is wiped after the call.
func (s *KeyStore) PutKey(ctx context.Context, region string, keyType rotation.KeyType, kid string, value []byte) error {
	name, valid := s.name(keyType, kid)
	if !valid {
		return &Error{Op: "ssm PutParameter", Detail: "not a rotated key type or not a valid kid"}
	}
	// Base64 text only, so the value needs no JSON escaping and cannot break out.
	if len(value) == 0 || bytes.ContainsFunc(value, func(r rune) bool { return !isBase64Char(r) }) {
		return &Error{Op: "ssm PutParameter", Detail: "the value is not base64 text"}
	}
	body := make([]byte, 0, 160+len(name)+len(value))
	body = append(body, `{"Name":"`...)
	body = append(body, name...)
	body = append(body, `","Overwrite":false,"Tier":"Standard","Type":"SecureString","Value":"`...)
	body = append(body, value...)
	body = append(body, `"}`...)
	defer wipe(body)
	_, err := s.call(ctx, region, "PutParameter", body)
	if HasCode(err, "ParameterAlreadyExists") {
		return fmt.Errorf("%w (%s)", rotationports.ErrKeyExists, err.Error())
	}
	return err
}

func isBase64Char(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '='
}

// DeleteKey deletes a key. A name that does not exist counts as deleted.
func (s *KeyStore) DeleteKey(ctx context.Context, region string, keyType rotation.KeyType, kid string) error {
	name, valid := s.name(keyType, kid)
	if !valid {
		return &Error{Op: "ssm DeleteParameter", Detail: "not a rotated key type or not a valid kid"}
	}
	body, err := json.Marshal(struct {
		Name string `json:"Name"`
	}{name})
	if err != nil {
		return &Error{Op: "ssm DeleteParameter", Detail: "the request cannot be built"}
	}
	_, err = s.call(ctx, region, "DeleteParameter", body)
	if HasCode(err, "ParameterNotFound") {
		return nil
	}
	return err
}
