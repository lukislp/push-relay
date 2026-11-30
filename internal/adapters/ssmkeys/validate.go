package ssmkeys

import (
	"fmt"
	"strings"
)

// Limits of Parameter Store names. A name has at most 15 levels and 1011
// characters including the path.
// https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-su-create.html
const (
	maxNameLevels = 15
	maxNameLen    = 1011
	maxKIDLen     = 16 // internal/core: 1..16 characters
	maxTypeLen    = 64
)

// validatePrefix checks the configured path (RELAY_KEY_SSM_PATH) strictly: an
// absolute path of segments made of letters, digits, '_', '-' and '.', none
// empty, none made only of dots, no trailing slash, and short enough that
// "<prefix>/<key type>/<kid>" is still a valid name. Everything else is refused,
// in particular wildcards, '%' escapes, whitespace and control characters, so a
// configured path can never address anything but a plain hierarchy.
func validatePrefix(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("the path is empty")
	case p[0] != '/':
		return fmt.Errorf("the path is not absolute")
	case p == "/" || p[len(p)-1] == '/':
		return fmt.Errorf("the path has a trailing slash")
	case len(p) > maxNameLen-maxTypeLen-maxKIDLen-2:
		return fmt.Errorf("the path is too long")
	}
	segments := strings.Split(p[1:], "/")
	if len(segments)+2 > maxNameLevels {
		return fmt.Errorf("the path has too many levels")
	}
	for _, s := range segments {
		if err := validateSegment(s, false); err != nil {
			return err
		}
	}
	return nil
}

// validateSegment accepts a path segment of Parameter Store characters. When
// strict is true the dot is refused too (key types and kids have none).
func validateSegment(s string, strict bool) error {
	if s == "" {
		return fmt.Errorf("a path segment is empty")
	}
	if strings.Trim(s, ".") == "" {
		return fmt.Errorf("a path segment consists of dots only")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || (c == '.' && !strict)
		if !ok {
			return fmt.Errorf("a path segment has a character outside letters, digits, '_', '-' and '.'")
		}
	}
	return nil
}

// validKeyType reports whether t may be a key type name: 1..64 letters, digits,
// '_' or '-'. It does not say whether the type is known.
func validKeyType(t string) bool {
	return len(t) >= 1 && len(t) <= maxTypeLen && validateSegment(t, true) == nil
}

// validKID reports whether kid has the syntax internal/core requires of a key
// id: 1..16 ASCII letters, digits, '_' or '-'. The core's own validator is not
// exported; a test pins this function to core.NewKeyRing.
func validKID(kid string) bool {
	return len(kid) >= 1 && len(kid) <= maxKIDLen && validateSegment(kid, true) == nil
}

// kidOf returns the kid of a parameter name under path: the name must be
// "<path>/<kid>" exactly, with a valid kid. A longer name (a nested element),
// another prefix, a different case or anything else is refused.
func kidOf(path, name string) (string, error) {
	rest, ok := strings.CutPrefix(name, path+"/")
	if !ok {
		return "", fmt.Errorf("the name is not directly under the requested path")
	}
	if strings.Contains(rest, "/") {
		return "", fmt.Errorf("the name has a nested path element")
	}
	if !validKID(rest) {
		return "", fmt.Errorf("the last element is not a valid key id")
	}
	return rest, nil
}
