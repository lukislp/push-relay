package apns

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lukislp/push-relay/internal/core"
	"github.com/lukislp/push-relay/internal/ports"
)

// allowedByThePort is the rule of ports.PushGateway, restated from the list the port
// publishes: a gateway may give these results and no others.
func allowedByThePort(res core.Result) bool {
	switch res.Code {
	case core.ResultAccepted, core.ResultTokenInvalid, core.ResultUnavailable:
		return true
	case core.ResultRateLimited:
		return res.RetryAfter >= 0
	case core.ResultRejected:
		return slices.Contains(ports.GatewayRefusals(), res.Reason)
	}
	return false
}

// providerReasons returns every string literal of result.go: the vocabulary of the provider
// the classifier knows. The classifier is then run over every status with every one of them,
// plus the answers it does not know, so no row of its table can escape the check.
func providerReasons(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "result.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"": true, "SomethingNew": true}
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil {
				seen[s] = true
			}
		}
		return true
	})
	var out []string
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// TestEveryAnswerOfTheProviderMapsToAResultThePortAllows runs the classifier over every
// status from 100 to 599 with every reason it knows, and requires each result to be one a
// gateway may return (ports.PushGateway): nothing it produces can be turned into
// "unavailable, maybe delivered" by the application layer.
func TestEveryAnswerOfTheProviderMapsToAResultThePortAllows(t *testing.T) {
	reasons := providerReasons(t)
	if len(reasons) < 20 {
		t.Fatalf("found %d provider reasons in result.go: the enumeration would check too little", len(reasons))
	}
	for status := 100; status <= 599; status++ {
		for _, reason := range reasons {
			res, _ := classify(status, reason, time.Minute)
			if !allowedByThePort(res) {
				t.Fatalf("status %d reason %q gives %s, which the port does not allow", status, reason, res)
			}
		}
	}
}

// TestEveryRefusalOfTheGatewayItselfIsOnThePortsList feeds the gateway pushes with one
// defect each: it must refuse with a reason of the port's list and send nothing.
func TestEveryRefusalOfTheGatewayItselfIsOnThePortsList(t *testing.T) {
	tests := map[string]func(p *core.Push){
		"platform":    func(p *core.Push) { p.Platform = "android" },
		"environment": func(p *core.Push) { p.Environment = "staging" },
		"token":       func(p *core.Push) { p.Token = core.DeviceToken("not-hex") },
		"id":          func(p *core.Push) { p.ID = "x" },
		"ttl":         func(p *core.Push) { p.TTL = -time.Second },
		"collapse":    func(p *core.Push) { p.Collapse = "has space" },
		"type":        func(p *core.Push) { p.Type = "sms" },
		"urgency":     func(p *core.Push) { p.Urgency = "high" },
		"alert":       func(p *core.Push) { p.Alert = nil },
		"alert kid":   func(p *core.Push) { p.Alert.KID = "a.b" },
		"live activity without a body": func(p *core.Push) {
			p.Type, p.Alert = core.TypeLiveActivity, nil
		},
		"live activity state": func(p *core.Push) {
			*p = liveActivityPush(core.EventUpdate)
			p.LiveActivity.State = []byte(`[1]`)
		},
		"live activity event": func(p *core.Push) {
			*p = liveActivityPush("pause")
		},
		"oversized payload": func(p *core.Push) {
			*p = liveActivityPush(core.EventUpdate)
			p.LiveActivity.State = []byte(`{"a":"` + strings.Repeat("x", core.ProviderPayloadLimit) + `"}`)
		},
	}
	for name, mod := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			p := alertPush()
			mod(&p)
			res, err := h.gw.Deliver(context.Background(), p)
			if err != nil {
				t.Fatalf("Deliver returned an error: %v", err)
			}
			if res.Code != core.ResultRejected || !allowedByThePort(res) {
				t.Fatalf("got %s, want a rejection with a reason of the port's list", res)
			}
			if n := len(h.prod.requests()) + len(h.dev.requests()); n != 0 {
				t.Fatalf("a refused push sent %d requests", n)
			}
		})
	}
}
