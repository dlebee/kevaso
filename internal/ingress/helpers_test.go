package ingress

import (
	kicdrivers "kevaso.com/core/builtin/kii"
	"kevaso.com/core/sdk/kii"
)

func builtins() kii.Registry { return kicdrivers.Builtin() }
