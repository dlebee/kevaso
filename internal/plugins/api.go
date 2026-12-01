package plugins

import (
	"context"
	"net/http"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/driver"
)

// FromAPI wires r to the cluster: its StorageClasses and Providers (informers, already running),
// and the secrets of kevaso-system a StorageClass names, read through c at each call.
func (r *Registry) FromAPI(c *client.Client, classes, providers *informer.Informer) {
	r.StorageClasses = func() []*v1.StorageClass {
		var out []*v1.StorageClass
		for _, o := range classes.List() {
			if sc, ok := o.(*v1.StorageClass); ok && sc.Name != v1.VolumeLocal { // local's object sets only its reclaim policy
				out = append(out, sc)
			}
		}
		return out
	}
	r.LocalClass = func() *v1.StorageClass {
		if o, ok := classes.Get("", v1.VolumeLocal); ok {
			sc, _ := o.(*v1.StorageClass)
			return sc
		}
		return nil
	}
	r.DevicePrefixes = func(name string) ([]string, bool) {
		o, ok := providers.Get("", name)
		if !ok {
			return nil, false
		}
		p, ok := o.(*v1.Provider)
		if !ok {
			return nil, false
		}
		return p.Spec.DevicePrefixes, true
	}
	r.Secret = func(ctx context.Context, name string) (map[string][]byte, error) {
		p, err := client.Path("Secret", v1.SystemNamespace, name)
		if err != nil {
			return nil, err
		}
		var v client.SecretValue
		if err := c.Call(ctx, http.MethodGet, p+"/value?key="+v1.AllKeys, nil, &v); err != nil {
			return nil, err
		}
		return v.Data, nil
	}
}

// Probe asks the side at socket what it serves (GetInfo only: registering is the registry's), as
// interface → the highest version both speak; nil when it doesn't answer.
func Probe(ctx context.Context, socket string) map[string]string {
	conn := driver.Dial(socket)
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	info, err := driver.NewRegistrar(conn).GetInfo(ctx)
	if err != nil {
		return nil
	}
	picked, _ := driver.Negotiate(info.Interfaces, ours)
	return picked
}

// Interfaces are what provider name's registered side serves here, by interface and version (nil:
// not registered).
func (r *Registry) Interfaces(name string) map[string]string {
	if p, ok := r.Provider(name); ok {
		return p.Info.Interfaces
	}
	return nil
}
