package awsrotate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/rotationports"
)

// TestRunLock runs the lock against a fake Parameter Store that keeps one parameter
// and refuses a second create, as PutParameter with Overwrite false does.
func TestRunLock(t *testing.T) {
	var mu sync.Mutex
	var held bool
	var created float64
	var description string
	var lastPut map[string]any
	f := newFake(t, func(r request) (int, string, map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		const name = "/push-relay/app/ticket/rotate-lock/held"
		switch r.target {
		case "AmazonSSM.DescribeParameters":
			var req struct {
				ParameterFilters []struct {
					Key, Option string
					Values      []string
				}
			}
			_ = json.Unmarshal(r.body, &req)
			if len(req.ParameterFilters) != 1 || req.ParameterFilters[0].Key != "Name" || req.ParameterFilters[0].Values[0] != name {
				return 400, `{"__type":"ValidationException"}`, nil
			}
			if !held {
				return 200, `{"Parameters":[]}`, nil
			}
			b, _ := json.Marshal(map[string]any{"Parameters": []map[string]any{{"Name": name, "LastModifiedDate": created, "Description": description}}})
			return 200, string(b), nil
		case "AmazonSSM.PutParameter":
			_ = json.Unmarshal(r.body, &lastPut)
			if lastPut["Name"] != name || lastPut["Overwrite"] != false || lastPut["Type"] != "String" {
				return 400, `{"__type":"ValidationException"}`, nil
			}
			if held {
				return 400, `{"__type":"ParameterAlreadyExists"}`, nil
			}
			held, created = true, 1803871020.5
			description, _ = lastPut["Description"].(string)
			return 200, `{"Version":1}`, nil
		case "AmazonSSM.DeleteParameter":
			if !held {
				return 400, `{"__type":"ParameterNotFound"}`, nil
			}
			held = false
			return 200, `{}`, nil
		}
		return 400, "", nil
	})
	l, err := NewRunLock(f.client(t), "/push-relay/app", "eu-central-1")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if info, err := l.Observe(ctx); err != nil || info.Exists {
		t.Fatalf("observe free: %+v %v", info, err)
	}
	if w := l.Where(); w.Region != "eu-central-1" || w.RemoveByHand != "aws ssm delete-parameter --region eu-central-1 --name /push-relay/app/ticket/rotate-lock/held" {
		t.Fatalf("where = %+v", w)
	}
	if err := l.Take(ctx, "run 123/1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastPut["Description"].(string), "run 123/1") {
		t.Errorf("the holder is not in the description: %v", lastPut)
	}
	if err := l.Take(ctx, "run 124/1"); !errors.Is(err, rotationports.ErrLockHeld) {
		t.Fatalf("a second take: %v", err)
	}
	info, err := l.Observe(ctx)
	if err != nil || !info.Exists || info.Since.Unix() != 1803871020 || info.Since.Location() != time.UTC || info.Holder != "run 123/1" {
		t.Fatalf("observe held: %+v %v", info, err)
	}
	if err := l.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(ctx); err != nil {
		t.Fatalf("releasing a lock already gone: %v", err)
	}
	if f.last().region != "eu-central-1" {
		t.Error("the lock is not kept in the primary region")
	}
	if err := l.Take(ctx, "bad\nholder"); err == nil {
		t.Error("a holder with a line break was accepted")
	}
	if _, err := NewRunLock(f.client(t), "/push-relay/app", "nowhere"); err == nil {
		t.Error("a bad region was accepted")
	}
}

// TestRunLockIsInvisibleToKeyListings: the lock's name is nested one level below the
// ticket keys, which a one-level listing of the ticket path does not return.
func TestRunLockIsInvisibleToKeyListings(t *testing.T) {
	dir := "/push-relay/app/ticket/"
	rest := strings.TrimPrefix("/push-relay/app"+LockName, dir)
	if !strings.Contains(rest, "/") {
		t.Fatalf("the lock %q is directly under %q and would be read as a key", LockName, dir)
	}
	if !strings.HasPrefix("/push-relay/app"+LockName, dir) {
		t.Fatalf("the lock is outside the rotation role's write permission (ticket/*)")
	}
}
