// Package ghactions is the rotation tool's output adapter: it writes the run's
// findings to the log (with GitHub Actions annotations when enabled), masks access key
// ids with the ::add-mask:: workflow command, and writes the job summary. It implements
// rotationports.Reporter and rotationports.Masker.
//
// Only what the rotator hands it is written: kids, times, fingerprints and fixed
// texts. It never receives a key value or a secret, so none can reach the log, the
// summary file or $GITHUB_ENV (which it never touches).
package ghactions

import (
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/lukislp/push-relay/internal/rotation"
	"github.com/lukislp/push-relay/internal/rotationports"
)

// Output writes to the log and remembers the lines for the summary.
type Output struct {
	mu      sync.Mutex
	w       io.Writer
	actions bool
	lines   []rotation.Finding
}

var (
	_ rotationports.Reporter = (*Output)(nil)
	_ rotationports.Masker   = (*Output)(nil)
)

// New returns an Output that writes to w. actions turns on the workflow commands
// (annotations and masking), as when running in GitHub Actions.
func New(w io.Writer, actions bool) *Output { return &Output{w: w, actions: actions} }

// escape encodes the characters a workflow command must not carry raw.
func escape(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// Report writes one finding.
func (o *Output) Report(f rotation.Finding) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lines = append(o.lines, f)
	text := escape(f.Text)
	switch {
	case o.actions && f.Severity == rotation.Alert:
		_, _ = fmt.Fprintf(o.w, "::error::%s\n", text)
	case o.actions && f.Severity == rotation.Warning:
		_, _ = fmt.Fprintf(o.w, "::warning::%s\n", text)
	default:
		_, _ = fmt.Fprintf(o.w, "[%s] %s\n", f.Severity, text)
	}
}

// Mask hides v in the rest of the job's log. Outside GitHub Actions it does nothing:
// the value is never printed either way.
func (o *Output) Mask(v string) {
	if !o.actions || v == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, _ = fmt.Fprintf(o.w, "::add-mask::%s\n", escape(v))
}

// Summary renders the findings as Markdown for the job summary.
func (o *Output) Summary(title string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var b strings.Builder
	b.WriteString("### " + title + "\n\n")
	for _, f := range o.lines {
		text := strings.NewReplacer("\r", " ", "\n", " ", "|", "\\|").Replace(f.Text)
		b.WriteString("- **" + f.Severity.String() + "** " + text + "\n")
	}
	return b.String()
}
