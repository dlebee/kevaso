package openshell

import (
	"fmt"
	"regexp"
	"strings"
)

// K-066: an env name that reaches a command kevasod runs as root is checked where it's used,
// whatever admission said.
var envName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// reservedEnv are variables the CLI (or anything it loads) acts on.
var reservedEnv = []string{"HOME", "PATH", "SHELL", "USER", "TMPDIR", "IFS", "ENV", "BASH_ENV"}

// CheckEnvName refuses an env name that isn't a plain variable name, or one the CLI, the dynamic
// linker or the shell acts on.
func CheckEnvName(env string) error {
	if !envName.MatchString(env) {
		return fmt.Errorf("env %q: a variable name is A-Z, 0-9 and _, at most 64", env)
	}
	for _, p := range []string{"LD_", "OPENSHELL_", "XDG_", "GCONV_", "MALLOC_"} {
		if strings.HasPrefix(env, p) {
			return fmt.Errorf("env %q: %s* variables steer the programs that receive them", env, p)
		}
	}
	for _, r := range reservedEnv {
		if env == r {
			return fmt.Errorf("env %q: a variable the programs that receive it act on", env)
		}
	}
	return nil
}
