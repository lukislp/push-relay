package awsrotate

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
)

// Alarm publishes the rotation alert to the app's alarm topic.
type Alarm struct {
	c      *Client
	topic  string
	region string
}

var topicPattern = regexp.MustCompile(`^arn:aws:sns:([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}):[0-9]{12}:[A-Za-z0-9_-]{1,256}$`)

// ErrNoTopic is returned by Publish when the topic does not exist (no ALARM_EMAIL was
// set, so the infra did not create it).
var ErrNoTopic = &Error{Op: "sns Publish", Detail: "the alarm topic does not exist"}

// NewAlarm returns the adapter for the topic ARN.
func NewAlarm(c *Client, topicARN string) (*Alarm, error) {
	m := topicPattern.FindStringSubmatch(topicARN)
	if c == nil || m == nil {
		return nil, &Error{Op: "config", Detail: "the alarm topic ARN is not valid"}
	}
	return &Alarm{c: c, topic: topicARN, region: m[1]}, nil
}

// Publish sends a fixed text. Subject and message are the caller's and must hold no
// secret; the tool passes the app and the run URL only.
func (a *Alarm) Publish(ctx context.Context, subject, message string) error {
	params := url.Values{
		"Action":   {"Publish"},
		"Version":  {"2010-03-31"},
		"TopicArn": {a.topic},
		"Subject":  {subject},
		"Message":  {message},
	}
	ans, err := a.c.do(ctx, call{
		op: "sns Publish", service: "sns", region: a.region, method: http.MethodPost, path: "/",
		headers: map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
		body:    []byte(params.Encode()),
	})
	if err != nil {
		return err
	}
	if !ok(ans.status) {
		e := failure("sns Publish", ans)
		if e.Code == "NotFound" {
			return ErrNoTopic
		}
		return e
	}
	return nil
}
