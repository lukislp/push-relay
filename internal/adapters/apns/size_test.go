package apns

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

// The core's largest content: 2560 padded plaintext bytes plus nonce and tag, in base64url.
const (
	coreMaxE     = (12+2560+16)*4/3 + 1 // 3451 characters
	coreMaxKID   = 32
	coreMaxGroup = 43
)

func TestTheCoresWrapperMarginIsEnoughForTheLargestAlert(t *testing.T) {
	if coreMaxE != 3451 {
		t.Fatalf("test constant out of step: %d", coreMaxE)
	}
	// The longest configuration the constructor accepts.
	cfg := baseConfig()
	cfg.Fallback = Fallback{TitleKey: strings.Repeat("t", maxLocKeyChars), BodyKey: strings.Repeat("b", maxLocKeyChars)}
	norm, err := cfg.normalized()
	if err != nil {
		t.Fatal(err)
	}
	worst := 0
	for _, u := range []core.Urgency{core.UrgencyNormal, core.UrgencyTimeSensitive, core.UrgencyCritical} {
		p := alertPush()
		p.Urgency = u
		p.Collapse = strings.Repeat("C", 43)
		p.Alert = &core.AlertBody{KID: strings.Repeat("k", coreMaxKID), E: strings.Repeat("E", coreMaxE), Group: strings.Repeat("G", coreMaxGroup)}
		out, bad := norm.buildPayload(p, testNow)
		if bad != nil {
			t.Fatalf("%s: the largest valid alert was refused: %v", u, bad)
		}
		wrapper := len(out) - coreMaxE - coreMaxKID - coreMaxGroup
		t.Logf("%s: payload %d bytes, wrapper %d bytes (margin %d)", u, len(out), wrapper, core.ProviderWrapperMargin)
		if wrapper > worst {
			worst = wrapper
		}
		if len(out) > core.ProviderPayloadLimit {
			t.Errorf("%s: payload %d exceeds the limit", u, len(out))
		}
		// The core's own accounting also counts the collapse value, which is a header here.
		if len(out)+len(p.Collapse) > coreMaxE+coreMaxKID+2*coreMaxGroup+core.ProviderWrapperMargin {
			t.Errorf("%s: the wrapper is larger than the core's margin", u)
		}
	}
	if worst > core.ProviderWrapperMargin {
		t.Errorf("wrapper of %d bytes does not fit the margin of %d", worst, core.ProviderWrapperMargin)
	}
	t.Logf("largest wrapper measured: %d bytes", worst)
}

func TestAPayloadBeyondTheProviderLimitIsRefusedAndNothingIsSent(t *testing.T) {
	h := newHarness(t)
	p := liveActivityPush(core.EventUpdate)
	p.LiveActivity.State = []byte(`{"t":"` + strings.Repeat("x", core.ProviderPayloadLimit) + `"}`)
	res := h.deliver(p)
	if res.Code != core.ResultRejected || res.Reason != core.ReasonTooLarge {
		t.Errorf("result = %v", res)
	}
	if len(h.prod.requests()) != 0 {
		t.Error("an oversize payload was sent")
	}
	// Exactly at the limit is accepted.
	cfg, _ := baseConfig().normalized()
	base, _ := cfg.buildPayload(liveActivityPush(core.EventUpdate), testNow)
	p = liveActivityPush(core.EventUpdate)
	pad := core.ProviderPayloadLimit - len(base)
	p.LiveActivity.State = []byte(`{"phase":"work","left":1500,"p":"` + strings.Repeat("x", pad-len(`,"p":""`)) + `"}`)
	out, bad := cfg.buildPayload(p, testNow)
	if bad != nil || len(out) != core.ProviderPayloadLimit {
		t.Errorf("a payload of exactly %d bytes: len %d, %v", core.ProviderPayloadLimit, len(out), bad)
	}
}

func FuzzBuildPayload(f *testing.F) {
	f.Add("k1", "QUJDREVGRw", "R1JPVVA", `{"phase":"work"}`, `{"a":1}`, "done", "25", uint8(0), uint8(0))
	f.Add("", "", "", `{`, ``, "", "", uint8(1), uint8(2))
	f.Add("x\r\ny", strings.Repeat("A", 4100), "-_", `{"a":"<>& "}`, `[]`, "k", "1e999", uint8(2), uint8(1))
	cfg, err := baseConfig().normalized()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, kid, e, group, state, attrs, alertKey, arg string, typ, urg uint8) {
		p := alertPush()
		p.Urgency = []core.Urgency{core.UrgencyNormal, core.UrgencyTimeSensitive, core.UrgencyCritical, "bogus"}[urg%4]
		switch typ % 3 {
		case 0:
			p.Alert = &core.AlertBody{KID: kid, E: e, Group: group}
		case 1:
			p.Type, p.Alert = core.TypeBackground, nil
		case 2:
			p = liveActivityPush([]core.LiveActivityEvent{core.EventUpdate, core.EventStart, core.EventEnd}[urg%3])
			p.Urgency = core.UrgencyNormal
			p.LiveActivity.State = []byte(state)
			if p.LiveActivity.Event == core.EventStart {
				p.LiveActivity.Attributes = []byte(attrs)
			}
			p.LiveActivity.Alert = &core.LiveActivityAlert{Key: alertKey, Args: []json.Number{json.Number(arg)}}
		}
		out, bad := cfg.buildPayload(p, testNow)
		if bad != nil {
			if bad.Result.Code != core.ResultRejected || bad.Result.Reason == "" {
				t.Fatalf("a refusal that is not typed: %+v", bad.Result)
			}
			if out != nil {
				t.Fatal("a payload came with a refusal")
			}
			return
		}
		if len(out) > core.ProviderPayloadLimit {
			t.Fatalf("payload of %d bytes exceeds the limit", len(out))
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("output is not valid JSON: %v", err)
		}
		if _, ok := doc["aps"]; !ok {
			t.Fatal("no aps member")
		}
		for k := range doc {
			if k != "aps" && k != "e" && k != "kid" {
				t.Fatalf("unexpected top-level member %q", k)
			}
		}
	})
}
