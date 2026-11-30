// Package kii holds the built-in ingress drivers (sdk/kii): nginx, caddy and kong.
package kii

import (
	"kevaso.com/core/builtin/kii/caddy"
	"kevaso.com/core/builtin/kii/kong"
	"kevaso.com/core/builtin/kii/nginx"
	"kevaso.com/core/sdk/kii"
)

// Builtin is every built-in driver, by name.
func Builtin() kii.Registry {
	return kii.Registry{"nginx": nginx.Driver{}, "caddy": caddy.Driver{}, "kong": kong.Driver{}}
}
