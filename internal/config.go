package internal

import (
	"os"
	"regexp"
	"strings"
)

// chamberRe constrains chamber names because they flow into URL paths and
// nftables set names; restricting the alphabet keeps both unambiguous and
// injection-free.
var chamberRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidChamber reports whether name is an acceptable chamber identifier.
func ValidChamber(name string) bool {
	return chamberRe.MatchString(name)
}

// nodeRe constrains the node names a credential can be derived for. Dots are
// allowed because the client's default node is its hostname.
var nodeRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidNode reports whether name can identify a node credential.
func ValidNode(name string) bool {
	return nodeRe.MatchString(name)
}

// SecretForChamber resolves a chamber's client credential, preferring the
// per-chamber variable so one client can serve several chambers with the
// distinct secrets derived for each.
func SecretForChamber(chamber string) []byte {
	if v := os.Getenv("OPENSESAME_SECRET_" + EnvSuffix(chamber)); v != "" {
		return []byte(v)
	}
	if v := os.Getenv("OPENSESAME_SECRET"); v != "" {
		return []byte(v)
	}
	return nil
}

// EnvSuffix upper-cases a chamber name and replaces any character that cannot
// appear in an environment variable name (my-isp -> MY_ISP).
func EnvSuffix(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// EnvSuffixConflict reports the first pair of names in the list that resolve to
// the same environment-variable suffix. EnvSuffix folds case and rewrites every
// character outside [A-Z0-9] to '_', so vq and VQ — or my-isp and my_isp — are
// distinct chambers that would read one variable between them. A single process
// cannot be configured for both, so callers reject the pair instead of quietly
// handing them the same secret.
func EnvSuffixConflict(names []string) (string, string, bool) {
	seen := make(map[string]string, len(names))
	for _, name := range names {
		suffix := EnvSuffix(name)
		if prev, ok := seen[suffix]; ok {
			return prev, name, true
		}
		seen[suffix] = name
	}
	return "", "", false
}
