package ports

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/lukislp/push-relay/internal/core"
)

// pushGatewayDoc returns the documentation of the PushGateway interface as written in ports.go.
func pushGatewayDoc(t *testing.T) string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "ports.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.TYPE {
			for _, s := range g.Specs {
				if ts, ok := s.(*ast.TypeSpec); ok && ts.Name.Name == "PushGateway" && g.Doc != nil {
					return g.Doc.Text()
				}
			}
		}
	}
	t.Fatal("PushGateway has no documentation")
	return ""
}

// TestTheGatewayDocumentationListsExactlyTheRefusalsOfTheCode keeps the one rule in one
// place: the reasons the documentation names are the reasons GatewayRefusals returns, in
// both directions, so the text a reviewer reads is what the application layer enforces.
func TestTheGatewayDocumentationListsExactlyTheRefusalsOfTheCode(t *testing.T) {
	doc := strings.Join(strings.Fields(pushGatewayDoc(t)), " ")
	_, list, ok := strings.Cut(doc, "The reasons are those that describe the push as it was handed over: ")
	if !ok {
		t.Fatal("the documentation no longer has the sentence that lists the reasons")
	}
	list, _, _ = strings.Cut(list, ". The caller passes them on")
	var documented []core.Reason
	for _, part := range strings.Split(strings.ReplaceAll(list, " and ", ", "), ",") {
		if name := strings.TrimSpace(part); name != "" {
			documented = append(documented, core.Reason(name))
		}
	}
	got := GatewayRefusals()
	if len(got) == 0 {
		t.Fatal("no refusal is allowed")
	}
	slices.Sort(documented)
	want := slices.Clone(got)
	slices.Sort(want)
	if !slices.Equal(documented, want) {
		t.Errorf("documented %v, enforced %v", documented, want)
	}
	for _, r := range got {
		if r == "" || strings.ContainsAny(string(r), " ,.") {
			t.Errorf("reason %q is not a reason code", r)
		}
	}
}

// TestTheGatewayDocumentationStatesTheNothingSentRule keeps the rule the application layer
// relies on in the text a gateway author reads: nothing sent is unavailable with handed_off
// false and a nil error, and a non-nil error means the gateway cannot say.
func TestTheGatewayDocumentationStatesTheNothingSentRule(t *testing.T) {
	doc := strings.Join(strings.Fields(pushGatewayDoc(t)), " ")
	for _, want := range []string{
		"returns core.Unavailable(false) with a nil error",
		"A non-nil error means the gateway cannot say what happened",
		"the caller then answers core.Unavailable(true)",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the documentation no longer says %q", want)
		}
	}
}

func TestGatewayRefusalsHandsOutACopy(t *testing.T) {
	a := GatewayRefusals()
	a[0] = "changed"
	if GatewayRefusals()[0] == "changed" {
		t.Error("the list is shared")
	}
}
