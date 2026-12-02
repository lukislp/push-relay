package awsrotate

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"time"

	"github.com/lukislp/push-relay/internal/rotationports"
)

// LockName is the run lock's parameter, relative to the app's key path. It sits one
// level below the ticket keys, so it lies inside the rotation role's existing write
// permission (parameter/PREFIX/APP/ticket/*) and needs no new IAM statement. Neither
// the relay's key source (GetParametersByPath, not recursive) nor the rotator's own
// listing (DescribeParameters, Path OneLevel) sees a nested name, so it is never taken
// for a key.
const LockName = "/ticket/rotate-lock/held"

// RunLock is the rotation tool's run lock: a String parameter created with
// Overwrite false, which Parameter Store refuses atomically when it exists. Its age
// comes from DescribeParameters (LastModifiedDate), its value is never read.
type RunLock struct {
	c      *Client
	name   string
	region string
}

var _ rotationports.RunLock = (*RunLock)(nil)

var holderPattern = regexp.MustCompile(`^[A-Za-z0-9 ._:/#-]{0,200}$`)

// NewRunLock returns the lock of the app's key path, kept in one region (the primary).
func NewRunLock(c *Client, keyPath, region string) (*RunLock, error) {
	if c == nil || !keyPathPattern.MatchString(keyPath) || !validRegion(region) {
		return nil, &Error{Op: "config", Detail: "the key path or the lock region is not valid"}
	}
	return &RunLock{c: c, name: keyPath + LockName, region: region}, nil
}

func (l *RunLock) ssm(ctx context.Context, op string, body []byte) (answer, error) {
	ks := &KeyStore{c: l.c}
	return ks.call(ctx, l.region, op, body)
}

// Observe reports whether the lock exists and when it was written.
func (l *RunLock) Observe(ctx context.Context) (bool, time.Time, error) {
	body, err := json.Marshal(map[string]any{
		"ParameterFilters": []map[string]any{{"Key": "Name", "Option": "Equals", "Values": []string{l.name}}},
		"MaxResults":       describePageSize,
	})
	if err != nil {
		return false, time.Time{}, &Error{Op: "lock observe", Detail: "the request cannot be built"}
	}
	a, err := l.ssm(ctx, "DescribeParameters", body)
	if err != nil {
		return false, time.Time{}, err
	}
	var doc struct {
		Parameters []struct {
			Name             string  `json:"Name"`
			LastModifiedDate float64 `json:"LastModifiedDate"`
		} `json:"Parameters"`
	}
	if err := json.Unmarshal(a.body, &doc); err != nil {
		return false, time.Time{}, &Error{Op: "lock observe", Status: a.status, Detail: "the answer is not the expected JSON"}
	}
	for _, p := range doc.Parameters {
		if p.Name == l.name {
			if p.LastModifiedDate <= 0 || math.IsInf(p.LastModifiedDate, 0) || math.IsNaN(p.LastModifiedDate) {
				return false, time.Time{}, &Error{Op: "lock observe", Status: a.status, Detail: "the lock has no valid date"}
			}
			sec, frac := math.Modf(p.LastModifiedDate)
			return true, time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
		}
	}
	return false, time.Time{}, nil
}

// Take creates the lock; an existing one is rotationports.ErrLockHeld. holder is a
// public note (the run id), kept in the parameter's description.
func (l *RunLock) Take(ctx context.Context, holder string) error {
	if !holderPattern.MatchString(holder) {
		return &Error{Op: "lock take", Detail: "the holder is not a plain note"}
	}
	body, err := json.Marshal(map[string]any{
		"Name": l.name, "Type": "String", "Value": "held", "Overwrite": false, "Tier": "Standard",
		"Description": "push-relay rotation run lock: " + holder,
	})
	if err != nil {
		return &Error{Op: "lock take", Detail: "the request cannot be built"}
	}
	_, err = l.ssm(ctx, "PutParameter", body)
	if HasCode(err, "ParameterAlreadyExists") {
		return fmt.Errorf("%w (%s)", rotationports.ErrLockHeld, err.Error())
	}
	return err
}

// Release deletes the lock; a lock already gone counts as released.
func (l *RunLock) Release(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{"Name": l.name})
	if err != nil {
		return &Error{Op: "lock release", Detail: "the request cannot be built"}
	}
	_, err = l.ssm(ctx, "DeleteParameter", body)
	if HasCode(err, "ParameterNotFound") {
		return nil
	}
	return err
}
