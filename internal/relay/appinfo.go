package relay

import (
	"time"

	"github.com/lukislp/push-relay/internal/core"
)

// ContractName is the contract this relay speaks, as GET /v1/apps/{app_id} reports it.
const ContractName = "relay.v1"

// AppInfoView is the public description of the app an instance serves: what a client
// or a server needs to know to build a valid request. It is a strict subset of the
// profile and holds no key, no team identifier and no bundle identifier. The JSON
// tags are its wire form (contract/relay.v1/openapi.yaml, schema AppInfo).
type AppInfoView struct {
	AppID        string                  `json:"app_id"`
	Contract     string                  `json:"contract"`
	Platforms    map[string]PlatformView `json:"platforms"`
	Types        []string                `json:"types"`
	Urgency      []string                `json:"urgency"`
	Limits       map[string]LimitView    `json:"limits"`
	LiveActivity *LiveActivityView       `json:"liveactivity,omitempty"`
}

// PlatformView is what the instance accepts for one platform.
type PlatformView struct {
	Environments []string `json:"environments"`
}

// LimitView is the request budget of one urgency level.
type LimitView struct {
	Requests      int   `json:"requests"`
	WindowSeconds int64 `json:"window_seconds"`
}

// LiveActivityView is the Live Activity part of the profile.
type LiveActivityView struct {
	State          []FieldView    `json:"state"`
	FreeTextFields []string       `json:"free_text_fields"`
	PushToStart    bool           `json:"push_to_start"`
	Attributes     []FieldView    `json:"attributes,omitempty"`
	AlertKeys      map[string]int `json:"alert_keys"`
}

// FieldView is one field of a field specification, in the form of the profile document.
type FieldView struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Required  bool     `json:"required"`
	Min       *float64 `json:"min,omitempty"`
	Max       *float64 `json:"max,omitempty"`
	Values    []string `json:"values,omitempty"`
	MaxLength int      `json:"max_length,omitempty"`
}

// AppInfo is the use case behind GET /v1/apps/{app_id}.
type AppInfo struct {
	view AppInfoView
}

// NewAppInfo derives the public view from the profile once.
func NewAppInfo(profile *core.Profile) *AppInfo {
	v := AppInfoView{
		AppID:     profile.AppID(),
		Contract:  ContractName,
		Platforms: map[string]PlatformView{},
		Limits:    map[string]LimitView{},
	}
	for _, p := range []core.Platform{core.PlatformIOS} {
		pp, ok := profile.Platform(p)
		if !ok {
			continue
		}
		pv := PlatformView{Environments: []string{}}
		for _, e := range pp.Environments {
			pv.Environments = append(pv.Environments, string(e))
		}
		v.Platforms[string(p)] = pv
	}
	v.Types = []string{}
	for _, t := range profile.Types() {
		v.Types = append(v.Types, string(t))
	}
	v.Urgency = []string{}
	for _, u := range profile.Urgencies() {
		v.Urgency = append(v.Urgency, string(u))
		if l, ok := profile.Limit(u); ok {
			v.Limits[string(u)] = LimitView{Requests: l.Requests, WindowSeconds: int64(l.Window / time.Second)}
		}
	}
	if la := profile.LiveActivity(); la != nil {
		lv := &LiveActivityView{
			State:          fieldViews(la.State()),
			FreeTextFields: la.FreeTextFields(),
			PushToStart:    la.PushToStart(),
			AlertKeys:      map[string]int{},
		}
		if lv.FreeTextFields == nil {
			lv.FreeTextFields = []string{}
		}
		if la.PushToStart() {
			lv.Attributes = fieldViews(la.Attributes())
		}
		for _, k := range la.AlertKeys() {
			n, _ := la.AlertArgCount(k)
			lv.AlertKeys[k] = n
		}
		v.LiveActivity = lv
	}
	return &AppInfo{view: v}
}

// Get returns the public view when appID is the app this instance serves. A request
// for any other app gets nothing: one instance never answers for a neighbour.
func (a *AppInfo) Get(appID string) (AppInfoView, bool) {
	if appID != a.view.AppID {
		return AppInfoView{}, false
	}
	return a.view, true
}

func fieldViews(spec core.FieldSpec) []FieldView {
	fields := spec.Fields()
	out := make([]FieldView, 0, len(fields))
	for _, f := range fields {
		fv := FieldView{Name: f.Name, Kind: string(f.Kind), Required: f.Required}
		switch f.Kind {
		case core.KindInteger:
			lo, hi := float64(f.Min), float64(f.Max)
			fv.Min, fv.Max = &lo, &hi
		case core.KindNumber:
			fv.Min, fv.Max = f.NumMin, f.NumMax
		case core.KindEnum:
			fv.Values = f.Values
		case core.KindFreeText:
			fv.MaxLength = f.MaxLength
		}
		out = append(out, fv)
	}
	return out
}
