// Package kvo is the user CLI. Run takes its arguments and streams, so tests drive it directly.
//
//	kvo apply -f FILE|-             create or update every object in a YAML/JSON file
//	kvo get KIND [NAME] [-n NS|-A] [-o yaml|json]
//	kvo describe KIND NAME [-n NS]   everything about one object, for people
//	kvo delete KIND NAME [-n NS] [--uid UID] [--resource-version V] [--confirm-off]   only that object, as it was
//	kvo delete namespace NAME [--yes]   with what is in it: lists it and asks first; run again to resume
//	kvo delete all [-n NS] [--yes]      everything in the namespace, secrets included (it stays): asks first
//	kvo watch KIND [-n NS|-A]
//	kvo exec silo NAME [-n NS] [-it] -- CMD [ARGS…]   run a command in a silo (-t: on a terminal); exits with its code
//	kvo ssh silo NAME [-n NS]     a login shell in the silo, on a terminal (through the relay; no SSH)
//	kvo cp SRC DST [--max-size 1GiB]   copy a file or folder in or out: one side is silo/NAME:/PATH
//	kvo ui silo NAME [--no-browser]   a small local web page for one silo: a terminal and its files
//	kvo move silo NAME --to HOST [--recreate] [--confirm-fenced [--insist]]   move it (with its data if it can); --confirm-fenced and --insist need create on hosts/confirm-off (cluster-admin)
//	kvo login [SERVER --ca sha256:…] [--context NAME] [--no-browser]   sign in (browser + invite code)
//	kvo logout                    forget this context's session
//	kvo ctx [NAME]                list contexts, or switch to one
//	kvo ns [NAME]                 show the default namespace, or set it for this context
//	kvo auth can-i VERB RESOURCE[/NAME|/SUBRESOURCE] [-n NS]   exits 0 for yes, 1 for no
//	kvo auth whoami
//	kvo create token NAME [-n NS] [--duration 1h]   a service account token, for CI ($KVO_TOKEN)
//	kvo label KIND NAME KEY=VALUE … [KEY- …] [-n NS]   set or remove labels on any object (kevaso.com/ ones are Kevaso's)
//	kvo users invite NAME [--group G]… [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] [--ttl 30m] [--replace]   a one-time sign-in code for a person
//	        and, if given, a role: a Role in NS, a ClusterRole in NS only, or a ClusterRole everywhere
//	        (cluster-admin only; prints the kvo login line and the code to send them). A name that
//	        exists gets a new code; --replace also ends their sessions and older invites
//	kvo users list | disable NAME | delete NAME   people, last seen oldest first (by role: list, update, delete on users)
//	kvo host list | drain NAME | uncordon NAME   hosts (by role: a cluster-admin)
//	kvo ingress install [--class public] [--driver nginx|caddy|kong] [--public] [--host-port internal|external | --provider P]
//	        [--host NAME=NAMESPACE[,NAMESPACE]]… [--image REF] [--runtime NAME] [--option K=V]…   an ingress class and its proxy silo
//	kvo ingress assign CLASS --host NAME=NAMESPACE[,NAMESPACE]…   host names a class serves, per namespace
//	kvo create secret NAME (--from-file KEY=F|KEY=-… | --generate KEY) [--type opaque|ed25519|ecdsa-p256]
//	        [--write-only] [--allow env,file,once,broker] [-l KEY=VALUE]…   values never on argv; keys always named
//	kvo create secret NAME --type registry --server HOST --username U --from-file password=-
//	                                            a registry credential, write-only; the password on stdin
//	kvo secret set NAME --from-file KEY=F|KEY=-…   set these keys (rotate): every silo using it follows
//	kvo secret set NAME --remove-key KEY…      remove keys
//	kvo get secret NAME --reveal --key KEY|"*"   one key, or every key (read-value; never a write-only secret)
//	kvo get approvals | kvo watch approvals    silos waiting for a person's yes to use a secret
//	kvo pane watch SILO                        follow a silo's panes (plain text; one way)
//	kvo pane bundle PANE -o FILE               save an HTML pane's bundle (for the panes app)
//	kvo approve NAME [--request ID] | kvo deny NAME [--reason R]   answer one (approve on that secret;
//	        people only); a yes is for the request ID read in kvo get approvals
//	kvo create ip NAME --type Host --host-address NAME   keep one of a host's extra addresses (pinned to it)
//	kvo create ip NAME --type Provider --provider P --region R   keep a provider's IP (follows its silo there)
//	kvo get ips | ipsets; kvo describe ip|ipset NAME; kvo delete ip NAME   (refused while a silo uses it)
//	        a silo uses one in a service: type: HostPort, hostPort: { ip: NAME } (or { worker: external|internal },
//	        { own: true } in a SiloSet); type: LoadBalancer, loadBalancer: { provider: P }
//	kvo plugin search|install|list|upgrade|remove|index …   client plugins; kvo NAME runs one (plugins.go)
//
// The cluster comes from --server or $KVO_SERVER (plain HTTP, for `kevasod dev`), otherwise from the
// kvo config's current context (or --context): TLS with a pinned CA and a client certificate, as
// `kvoadm system install` writes it. With neither, it's http://127.0.0.1:8080. M4 adds `kvo login`.
package kvo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/kvoconfig"
)

// DefaultServer is where `kevasod dev` listens.
const DefaultServer = "http://127.0.0.1:8080"

type opts struct {
	server, context, namespace, output, file string
	serverFlag                               string // --server as given (not $KVO_SERVER)
	ca                                       string // kvo login: the CA fingerprint to pin
	duration                                 string // kvo create token
	reason                                   string // kvo deny / approve
	moveTo                                   string // kvo move --to
	recreate, confirmFenced, insist          bool   // kvo move
	confirmOff                               bool   // kvo delete host: the machine is off or wiped
	uid, resourceVersion                     string // kvo delete: only the object seen
	request                                  string // kvo approve: the request read
	all, noBrowser                           bool
	secret                                   secretOpts
	sets                                     setOpts
	term                                     termOpts  // exec -it, cp, ui (terminal.go, copy.go)
	lease                                    leaseOpts // kvo open / close (leases.go)
	ip                                       ipOpts    // kvo create ip (ips.go)
	args                                     []string
	command                                  []string // after --
	ctxNamespace                             string   // the context's default namespace
	ctxServer                                string   // the server this command talks to (kvo users invite prints it)
	groups                                   []string // kvo users invite --group
	role, clusterRole, ttl                   string   // kvo users invite --role, --cluster-role, --ttl
	topWatch                                 bool     // kvo top --watch
	replace                                  bool     // kvo users invite --replace
}

func parse(args []string, env func(string) string) (opts, error) {
	o := opts{server: env("KVO_SERVER")}
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func() (string, error) {
			if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "-") {
				return v, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", a)
			}
			i++
			return args[i], nil
		}
		if a == "--" {
			o.command = args[i+1:]
			break
		}
		name, _, _ := strings.Cut(a, "=")
		var err error
		switch name {
		case "--server":
			o.server, err = val()
			o.serverFlag = o.server
		case "--context":
			o.context, err = val()
		case "-n", "--namespace":
			o.namespace, err = val()
		case "-o", "--output":
			o.output, err = val()
		case "-f", "--filename":
			if o.file != "" { // only one is read: a second would be dropped without a word
				return o, fmt.Errorf("one -f per command (kvo applies one file, or - for stdin): apply each file on its own, or put them in one file with --- between")
			}
			o.file, err = val()
		case "-A", "--all-namespaces":
			o.all = true
		case "--ca":
			o.ca, err = val()
		case "--no-browser":
			o.noBrowser = true
		case "--duration":
			o.duration, err = val()
		case "--group":
			var g string
			g, err = val()
			o.groups = append(o.groups, g)
		case "--role":
			o.role, err = val()
		case "--cluster-role":
			o.clusterRole, err = val()
		case "--ttl":
			o.ttl, err = val()
		case "--reason":
			o.reason, err = val()
		case "--to":
			o.moveTo, err = val()
		case "--port":
			var p string
			p, err = val()
			o.lease.ports = append(o.lease.ports, p)
		case "--for":
			o.lease.forDur, err = val()
		case "--watch", "-w":
			o.topWatch = true
		case "--no-wait":
			o.lease.noWait = true
		case "--recreate":
			o.recreate = true
		case "--replace":
			o.replace = true
		case "--confirm-fenced":
			o.confirmFenced = true
		case "--confirm-off":
			o.confirmOff = true
		case "--insist":
			o.insist = true
		case "--request":
			o.request, err = val()
		case "--uid":
			o.uid, err = val()
		case "--resource-version":
			o.resourceVersion, err = val()
		case "--from-file":
			var v string
			v, err = val()
			o.secret.fromFiles = append(o.secret.fromFiles, v)
		case "--from-literal":
			var v string
			v, err = val()
			o.secret.fromLiterals = append(o.secret.fromLiterals, v)
		case "--remove-key":
			var v string
			v, err = val()
			o.secret.removeKeys = append(o.secret.removeKeys, v)
		case "--key":
			o.secret.key, err = val()
		case "--i-know":
			o.secret.iKnow = true
		case "--generate":
			o.secret.generate, err = val()
		case "--type": // a secret's, or an IP's
			o.secret.typ, err = val()
			o.ip.typ = o.secret.typ
		case "--write-only":
			o.secret.writeOnly = true
		case "--registry":
			o.secret.server, err = val()
		case "--username":
			o.secret.username, err = val()
		case "--allow":
			var v string
			v, err = val()
			o.secret.allow = append(o.secret.allow, strings.Split(v, ",")...)
		case "-l", "--label":
			var v string
			v, err = val()
			o.secret.labels = append(o.secret.labels, v)
		case "--reveal":
			o.secret.reveal = true
		case "--instances", "--replicas":
			var v string
			if v, err = val(); err == nil {
				o.sets.instances, err = strconv.Atoi(v)
				o.sets.instancesSet = true
			}
		case "--rolling":
			o.sets.rolling = true
		case "--off":
			o.sets.off = true
		case "--yes":
			o.sets.yes = true
		case "-i", "--stdin":
			// stdin always reaches the command; accepted for people used to docker and kubectl
		case "-t", "--tty", "-it", "-ti":
			o.term.tty = true
		case "--max-size":
			o.term.maxSize, err = val()
		case "--host-address":
			o.ip.hostAddress, err = val()
		case "--provider":
			o.ip.provider, err = val()
		case "--region":
			o.ip.region, err = val()
		default:
			if strings.HasPrefix(a, "-") && a != "-" {
				return o, fmt.Errorf("unknown flag %s", a)
			}
			o.args = append(o.args, a)
		}
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

// Run runs one kvo command and returns its exit code.
// Commands are kvo's commands, as its usage lists them: each is one Run knows (kvo_test.go).
var Commands = []string{"apply", "get", "describe", "label", "top", "delete", "watch", "exec", "ssh", "cp", "ui", "scale", "reset",
	"restart", "protect", "move", "pane", "create", "secret", "ip", "approve", "deny", "open", "close", "ingress", "host", "users", "login",
	"logout", "ctx", "ns", "auth", "plugin"}

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: kvo "+strings.Join(Commands, "|")+" …")
		return 2
	}
	if code, ok := pluginDispatch(ctx, args, stdin, stdout, stderr); ok { // kvo plugin …, kvo NAME (plugins.go)
		return code
	}
	if args[0] == "ingress" { // its own flags (ingress.go)
		return ingressCommand(ctx, args[1:], stdout, stderr)
	}
	o, err := parse(args[1:], os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(safeTerminal(stderr), "kvo:", err)
		return 2
	}
	switch args[0] { // commands about the config itself
	case "login", "logout", "ctx", "ns":
		if err := configCommand(ctx, args[0], o, stdout, stderr); err != nil {
			_, _ = fmt.Fprintln(safeTerminal(stderr), "kvo:", err)
			return 1
		}
		return 0
	}
	registryServer(args[0], &o)
	c, err := clientFor(&o)
	if err != nil {
		_, _ = fmt.Fprintln(safeTerminal(stderr), "kvo:", err)
		return 1
	}
	c.Warnings = func(text string) { _, _ = fmt.Fprintln(stderr, "Warning:", text) }
	switch args[0] {
	case "auth":
		var code int
		code, err = auth(ctx, c, o, stdout)
		if err == nil {
			return code
		}
	case "apply":
		err = apply(ctx, c, o, stdin, stdout)
	case "get":
		err = get(ctx, c, o, stdout)
	case "describe":
		err = describe(ctx, c, o, stdout)
	case "top":
		err = top(ctx, c, o, stdout)
	case "create":
		what := ""
		if len(o.args) > 0 {
			what = o.args[0]
		}
		switch what {
		case "secret":
			err = createSecret(ctx, c, o, stdin, stdout)
		case "ip":
			err = createIP(ctx, c, o, stdout)
		case "token":
			err = createToken(ctx, c, o, stdout)
		default:
			err = fmt.Errorf("kvo create makes a token (kvo create token NAME), a secret or an ip; anything else (a namespace too) is written in YAML and applied: kvo apply -f FILE")
		}
	case "secret":
		err = secretCommand(ctx, c, o, stdin, stdout)
	case "ip":
		err = ipCommand(ctx, c, o, stdout)
	case "users":
		err = usersCommand(ctx, c, o, stdout)
	case "host":
		err = hostCommand(ctx, c, o, stdout)
	case "label":
		err = label(ctx, c, o, stdout)
	case "move":
		err = move(ctx, c, o, stdout)
	case "pane":
		err = paneCommand(ctx, c, o, stdout)
	case "approve", "deny":
		err = approve(ctx, c, o, args[0], stdin, stdout)
	case "open", "close":
		err = leaseCommand(ctx, c, o, args[0], stdout, stderr)
	case "delete":
		err = del(ctx, c, o, stdin, stdout)
	case "watch":
		err = watch(ctx, c, o, stdout)
	case "scale":
		err = scale(ctx, c, o, stdout)
	case "reset":
		err = reset(ctx, c, o, stdout)
	case "restart":
		err = restart(ctx, c, o, stdout)
	case "protect":
		err = protect(ctx, c, o, stdout)
	case "exec", "ssh":
		var code int
		if args[0] == "ssh" || o.term.tty {
			code, err = terminal(ctx, c, o, args[0], stdin, stdout)
		} else {
			code, err = execIn(ctx, c, o, stdin, stdout, stderr)
		}
		if err == nil {
			return code
		}
	case "cp":
		err = copyFiles(ctx, c, o, stdout, stderr)
	case "ui":
		err = siloUI(ctx, c, o, stdout, stderr)
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		_, _ = fmt.Fprintln(safeTerminal(stderr), "kvo:", err) // a cluster's or a proxy's words: nothing that drives the terminal
		return 1
	}
	return 0
}

// clientFor picks the cluster: --server / $KVO_SERVER, else the kvo config, else kevasod dev.
//
// For CI and scripts, $KVO_TOKEN (a service account token, from kvo create token) is sent as the
// bearer token: with --server https://… it needs $KVO_CA_FILE (the cluster CA); with a context it
// uses that context's server and CA and nothing else from it. A proxied context takes no token.
func clientFor(o *opts) (*client.Client, error) {
	token := os.Getenv("KVO_TOKEN")
	o.ctxServer = o.server
	if o.server != "" {
		if token == "" || !strings.HasPrefix(o.server, "https://") {
			return client.New(o.server), nil
		}
		ca, err := os.ReadFile(os.Getenv("KVO_CA_FILE"))
		if err != nil {
			return nil, fmt.Errorf("KVO_TOKEN with an https server needs KVO_CA_FILE: %w", err)
		}
		c, err := client.NewTLS(o.server, ca, nil, nil)
		if err != nil {
			return nil, err
		}
		c.Token = func(context.Context) (string, error) { return token, nil }
		return c, nil
	}
	path, err := kvoconfig.Path()
	if err != nil {
		return nil, err
	}
	cfg, err := kvoconfig.Load(path)
	if err != nil {
		return nil, err
	}
	// With a current context that is gone (a proxied one switched off), never the dev server instead.
	if len(cfg.Contexts) == 0 && o.context == "" && cfg.CurrentContext == "" {
		return client.New(DefaultServer), nil
	}
	if token != "" {
		name, kc, err := cfg.Resolve(o.context)
		if err != nil {
			return nil, err
		}
		if kc.Proxied() {
			return nil, fmt.Errorf("KVO_TOKEN can't be used with context %s: it is proxied, and its proxy has a sign-in of its own", name)
		}
		ca, err := os.ReadFile(kc.CA)
		if err != nil {
			return nil, err
		}
		c, err := client.NewTLS(kc.Server, ca, nil, nil)
		if err != nil {
			return nil, err
		}
		c.Token = func(context.Context) (string, error) { return token, nil }
		o.ctxNamespace, o.ctxServer = cfg.Contexts[name].Namespace, kc.Server
		return c, nil
	}
	c, name, err := cfg.Client(path, o.context)
	if err == nil {
		o.ctxNamespace, o.ctxServer = cfg.Contexts[name].Namespace, cfg.Contexts[name].Server
	}
	return c, err
}

// createToken: kvo create token NAME [-n NS] [--duration 1h] prints a service account token.
func createToken(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) != 2 || o.args[0] != "token" {
		return errors.New("create token needs the service account's NAME (kvo create token NAME -n NS)")
	}
	p, err := client.Path("ServiceAccount", defaultNS(o), o.args[1])
	if err != nil {
		return err
	}
	var resp client.TokenResponse
	if err := c.Call(ctx, http.MethodPost, p+"/token", client.TokenRequest{Duration: o.duration}, &resp); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, resp.Token)
	return nil
}

func defaultNS(o opts) string {
	switch {
	case o.namespace != "":
		return o.namespace
	case o.ctxNamespace != "":
		return o.ctxNamespace
	}
	return "default"
}

func kindOf(name string) (v1.KindInfo, error) {
	k, ok := v1.Lookup(name)
	if !ok {
		k, ok = v1.Lookup(strings.TrimSuffix(name, "s"))
	}
	if !ok {
		for _, kk := range v1.Kinds() {
			if strings.EqualFold(kk.Kind, name) || strings.EqualFold(kk.Plural, name) || slices.Contains(kk.ShortNames, strings.ToLower(name)) {
				return kk, nil
			}
		}
		return v1.KindInfo{}, fmt.Errorf("unknown kind %q (known: %s)", name, knownKinds())
	}
	return k, nil
}

func knownKinds() string {
	var ks []string
	for _, k := range v1.Kinds() {
		ks = append(ks, k.Plural)
	}
	return strings.Join(ks, ", ")
}

// ── apply ────────────────────────────────────────────────────────────────────

// readDocs splits YAML (one or many documents, or JSON) into JSON objects.
func readDocs(r io.Reader) ([][]byte, error) {
	dec := yaml.NewDecoder(r)
	var out [][]byte
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
}

func apply(ctx context.Context, c *client.Client, o opts, stdin io.Reader, stdout io.Writer) error {
	if o.file == "" {
		return errors.New("apply needs -f FILE (or -f - for stdin)")
	}
	r := stdin
	if o.file != "-" {
		f, err := os.Open(o.file)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	docs, err := readDocs(r)
	if err != nil {
		return fmt.Errorf("%s: %w", o.file, err)
	}
	for _, doc := range docs {
		obj, k, err := v1.DecodeStrict(doc)
		if err != nil {
			return networkingHint(err)
		}
		if k, err = objectKind(ctx, c, obj, k); err != nil {
			return err
		}
		m := obj.GetObjectMeta()
		if k.Scope == v1.Namespaced && m.Namespace == "" {
			m.Namespace = defaultNS(o)
		}
		what := strings.ToLower(k.Kind) + "/" + m.Name
		cur := k.New()
		err = c.Get(ctx, k.Kind, m.Namespace, m.Name, cur)
		switch {
		case client.IsNotFound(err):
			if err := c.Create(ctx, obj); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
			_, _ = fmt.Fprintln(stdout, what, "created")
		case err != nil:
			return fmt.Errorf("%s: %w", what, err)
		default:
			unchanged := false
			err := retryUpdate(func() error {
				if err := c.Get(ctx, k.Kind, m.Namespace, m.Name, cur); err != nil {
					return err
				}
				m.ResourceVersion = cur.GetObjectMeta().ResourceVersion
				same, err := wouldStore(ctx, c, obj, cur) // apply.go
				if err != nil {
					return err
				}
				if same {
					unchanged = true
					return nil
				}
				unchanged = false
				return c.Update(ctx, obj)
			})
			if err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
			if unchanged {
				_, _ = fmt.Fprintln(stdout, what, "unchanged")
				continue
			}
			_, _ = fmt.Fprintln(stdout, what, "configured")
		}
	}
	return nil
}

// ── get ──────────────────────────────────────────────────────────────────────

func get(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) < 1 {
		return fmt.Errorf("get needs a kind (%s)", knownKinds())
	}
	if o.args[0] == "kinds" {
		return getKinds(ctx, c, o.output, stdout)
	}
	k, err := resolveKind(ctx, c, o.args[0])
	if err != nil {
		return err
	}
	ns := ""
	if k.Scope == v1.Namespaced && !o.all {
		ns = defaultNS(o)
	}
	if o.secret.reveal {
		if k.Kind != "Secret" || len(o.args) != 2 {
			return errors.New("--reveal works with one secret: kvo get secret NAME --reveal --key KEY")
		}
		return revealValue(ctx, c, "Secret", ns, o.args[1], o.secret.key, stdout)
	}
	var objs []meta.Object
	if len(o.args) >= 2 {
		obj := k.New()
		if err := c.Get(ctx, k.Kind, ns, o.args[1], obj); err != nil {
			return err
		}
		objs = append(objs, obj)
	} else {
		l, err := c.List(ctx, k.Kind, ns)
		if err != nil {
			return err
		}
		for _, item := range l.Items {
			obj, _, err := v1.Decode(item)
			if err != nil {
				return err
			}
			objs = append(objs, obj)
		}
	}
	switch o.output {
	case "json":
		return printJSON(stdout, objs, len(o.args) < 2)
	case "yaml":
		return printYAML(stdout, objs, len(o.args) < 2)
	case "", "wide":
		if isDefined(k) {
			return printDefinedTable(ctx, c, stdout, k, objs, o.all)
		}
		return printTable(stdout, k, objs, o.all, o.output == "wide")
	default:
		return fmt.Errorf("unknown output %q: use yaml, json or wide", o.output)
	}
}

// printJSON prints one object (kvo get KIND NAME), or a list as an array, whatever its length,
// so a script reads the same shape for none, one or many.
func printJSON(w io.Writer, objs []meta.Object, list bool) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if !list && len(objs) == 1 {
		return enc.Encode(objs[0])
	}
	if objs == nil {
		objs = []meta.Object{}
	}
	return enc.Encode(objs)
}

// printYAML is printJSON's shape in YAML: one object as a mapping, a list as a sequence whatever
// its length ([] for none), never a stream of documents.
func printYAML(w io.Writer, objs []meta.Object, list bool) error {
	if !list && len(objs) == 1 {
		return writeYAML(w, objs[0])
	}
	if objs == nil {
		objs = []meta.Object{}
	}
	return writeYAML(w, objs)
}

// writeYAML writes v as YAML through its JSON form (so field names and omissions match -o json).
func writeYAML(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var m any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(m); err != nil {
		return err
	}
	_, err = w.Write(buf.Bytes())
	return err
}

func age(m *meta.ObjectMeta) string {
	if m.CreationTimestamp == nil {
		return "-"
	}
	return since(*m.CreationTimestamp)
}

// since is a short duration from t to now: 42s, 5m, 3h, 2d.
func since(t time.Time) string {
	d := time.Since(t).Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// summary is one line of an object's state, for watch.
func summary(obj meta.Object) string {
	var parts []string
	var conds []meta.Condition
	switch o := obj.(type) {
	case *v1.Silo:
		parts = append(parts, "phase="+dash(o.Status.Phase), "host="+dash(o.Status.Host))
		n := len(o.Status.Init)
		if o.Spec.Init != nil {
			n = max(n, len(o.Spec.Init.Steps))
		}
		if n > 0 {
			done := 0
			for _, st := range o.Status.Init {
				if st.State == "Done" {
					done++
				}
			}
			parts = append(parts, fmt.Sprintf("init=%d/%d", done, n))
		}
		if o.Status.SiloIP != "" {
			parts = append(parts, "address="+o.Status.SiloIP)
		}
		if o.Status.SiloIPv6 != "" {
			parts = append(parts, "ipv6="+o.Status.SiloIPv6)
		}
		conds = o.Status.Conditions
	case *v1.Unstructured:
		conds = unstructuredConditions(o)
	case *v1.Approval:
		c := approvalColumns(o, time.Now())
		parts = append(parts, "silo="+c[0], "secret="+c[1], "use="+c[2], "phase="+c[4], o.Spec.Summary)
	case *v1.Lease:
		c := leaseColumns(o, time.Now())
		parts = append(parts, "silo="+c[0], "port="+c[1], "phase="+c[2], c[3])
	case *v1.OpenShellPolicy:
		parts = append(parts, fmt.Sprintf("rules=%d", len(o.Spec.NetworkPolicies)))
	case *v1.Host:
		names := make([]string, 0, len(o.Status.Runtimes))
		for n := range o.Status.Runtimes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			rs := o.Status.Runtimes[n]
			p := n + "=" + rs.State
			if rs.Message != "" && rs.State != "Ready" {
				p += " (" + rs.Message + ")"
			}
			parts = append(parts, p)
		}
		conds = o.Status.Conditions
	}
	for _, cd := range conds { // say why something isn't true yet
		if cd.Status != meta.ConditionTrue && cd.Message != "" {
			parts = append(parts, fmt.Sprintf("%s: %s", cd.Type, cd.Message))
		}
	}
	return plain(strings.Join(parts, "  "), 0) // status text is the silo's and its host's: one safe line
}

func printTable(w io.Writer, k v1.KindInfo, objs []meta.Object, all, wide bool) error {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 3, ' ', 0)
	var head []string
	if all && k.Scope == v1.Namespaced {
		head = append(head, "NAMESPACE")
	}
	head = append(head, "NAME")
	switch k.Kind {
	case "Silo":
		head = append(head, "RUNTIME", "PHASE", "READY", "HOST")
		if wide {
			head = append(head, "SILO IP", "SILO IPV6", "MOVABLE", "ON-CP-LOSS")
		}
	case "Host":
		head = append(head, "INTERNAL IP", "EXTERNAL IP", "REGION", "COMPONENTS", "RUNTIMES")
	case "Namespace":
		head = append(head, "STATUS")
	case "Secret":
		head = append(head, "TYPE", "VERSION", "UPDATED", "READABLE")
	case "LeaderLease":
		head = append(head, "HOLDER", "RENEWED", "TRANSITIONS")
	case "EgressPolicy":
		head = append(head, "SILOS", "EGRESS")
	case "OpenShellPolicy":
		head = append(head, "RULES")
	case "Ingress":
		head = append(head, "CLASS", "HOSTS", "ADDRESS", "READY")
	case "Certificate":
		head = append(head, "HOSTS", "ISSUER", "EXPIRES", "READY")
	case "DNSRecord":
		head = append(head, "RECORD", "TARGET", "TYPE", "VALUES", "PROVIDER", "FROM", "PUBLISHED")
	case "SiloSet":
		head = append(head, "IMAGE", "INSTANCES", "READY", "UPDATED")
	case "Service":
		head = append(head, "TYPE", "CLUSTER IP", "LOAD-BALANCER IP", "PORTS", "ENDPOINTS", "SILO") // SILO: the silo whose service it is (- for a standalone one)
	case "IP":
		head = append(head, ipHead...)
	case "IPSet":
		head = append(head, ipsetHead...)
	case "VMImage":
		head = append(head, "VERSIONS", "DISK")
	case "Approval":
		head = append(head, "SILO", "SECRET", "USE", "FOR", "PHASE", "WHEN", "ANSWERED-BY", "REQUEST")
	case "Lease":
		head = append(head, leaseHead...)
	case "Pane":
		head = append(head, "SILO", "PANE", "KIND", "STATE", "UPDATED")
	case "HostDaemon":
		head = append(head, "PROVIDER", "SIDE", "HOST", "RUNTIME", "VERSION", "STATE", "ACTIVE", "LAST START")
	case "Provider":
		head = append(head, "VERSION", "NODES", "CONTROLLERS", "ACTIVE")
	case "VolumeClaim":
		head = append(head, "CLASS", "SIZE", "CAPACITY", "STATUS", "VOLUME")
	case "Volume":
		head = append(head, "CLASS", "SIZE", "RECLAIM", "STATUS", "CLAIM", "HOST") // HOST: where a local one's data is
	case "StorageClass":
		head = append(head, "PROVIDER", "DRIVER", "RECLAIM")
	}
	head = append(head, "AGE")
	_, _ = fmt.Fprintln(tw, strings.Join(head, "\t"))
	sort.Slice(objs, func(i, j int) bool {
		a, b := objs[i].GetObjectMeta(), objs[j].GetObjectMeta()
		return a.Namespace+"/"+a.Name < b.Namespace+"/"+b.Name
	})
	for _, obj := range objs {
		m := obj.GetObjectMeta()
		var row []string
		if all && k.Scope == v1.Namespaced {
			row = append(row, m.Namespace)
		}
		row = append(row, m.Name)
		switch o := obj.(type) {
		case *v1.Silo:
			row = append(row, o.Spec.Runtime, dash(o.Status.Phase), readiness(o.Status.Conditions), dash(o.Status.Host))
			if wide {
				row = append(row, dash(o.Status.SiloIP), dash(o.Status.SiloIPv6), dash(o.Status.Movable), cpLoss(o.Spec.Availability))
			}
		case *v1.Host:
			var comps, rts []string
			if o.Spec.Components.ControlPlane != nil {
				comps = append(comps, "control-plane")
			}
			if w := o.Spec.Components.Worker; w != nil {
				comps = append(comps, "worker")
				for _, r := range w.Runtimes {
					if st, ok := o.Status.Runtimes[r.Name]; ok {
						rts = append(rts, r.Name+":"+st.State)
					} else {
						rts = append(rts, r.Name)
					}
				}
			}
			region := dash(o.Spec.Region)
			if o.Spec.Zone != "" {
				region += "/" + o.Spec.Zone
			}
			if o.Spec.Unschedulable {
				comps = append(comps, "cordoned")
			}
			row = append(row, dash(o.Internal()), dash(o.External()), region, strings.Join(comps, ","), dash(strings.Join(rts, ",")))
		case *v1.Namespace:
			row = append(row, dash(o.Status.Phase))
		case *v1.Secret:
			typ, updated, readable := o.Spec.Type, "-", "yes"
			if typ == "" {
				typ = v1.SecretOpaque
			}
			if o.Status.UpdatedAt != nil {
				updated = since(*o.Status.UpdatedAt)
			}
			if !o.Readable() {
				readable = "write-only"
			}
			ver := "no value"
			if o.Status.Version > 0 {
				ver = fmt.Sprint(o.Status.Version)
			}
			row = append(row, typ, ver, updated, readable)
		case *v1.OpenShellPolicy:
			row = append(row, fmt.Sprint(len(o.Spec.NetworkPolicies)))
		case *v1.HostDaemon:
			active, started := "-", "-"
			if o.Spec.Side == v1.SideController {
				active = "no"
				if o.Status.Active {
					active = "yes"
				}
			}
			if o.Status.LastStart != nil {
				started = since(*o.Status.LastStart) + " ago"
			}
			row = append(row, o.Spec.Provider, o.Spec.Side, o.Spec.Host, dash(o.Spec.Runtime), dash(o.Spec.Version), dash(o.Status.State), active, started)
		case *v1.Provider:
			count := func(c v1.ProviderSideCount) string { return fmt.Sprintf("%d/%d", c.Running, c.Total) }
			row = append(row, dash(o.Spec.Version), count(o.Status.Nodes), count(o.Status.Controllers), dash(o.Status.ActiveHost))
		case *v1.LeaderLease:
			renewed := "-"
			if o.Spec.RenewTime != nil {
				renewed = since(*o.Spec.RenewTime) + " ago"
			}
			row = append(row, dash(o.Spec.Holder), renewed, fmt.Sprint(o.Spec.Transitions))
		case *v1.EgressPolicy:
			var eg []string
			for _, e := range o.Spec.Egress {
				eg = append(eg, e.To)
			}
			sel := "<all>"
			if len(o.Spec.SiloSelector) > 0 {
				sel = pairs(o.Spec.SiloSelector)
			}
			row = append(row, sel, dash(strings.Join(eg, ",")))
		case *v1.Ingress:
			row = append(row, o.Spec.IngressClass, strings.Join(o.Spec.Hosts, ","), dash(o.Status.Address), readiness(o.Status.Conditions))
		case *v1.DNSRecord:
			typ, vals := recordShown(o)
			row = append(row, v1.NormalizeDNS(o.Spec.Name), dash(o.Spec.Target.String()), typ, vals, o.Spec.Provider, recordFrom(o), conditionShort(o.Status.Conditions, v1.ConditionDNS))
		case *v1.Certificate:
			exp := "-"
			if o.Status.NotAfter != nil {
				exp = o.Status.NotAfter.Local().Format("2006-01-02")
			}
			row = append(row, strings.Join(o.Spec.Hosts, ","), o.Spec.Issuer, exp, readiness(o.Status.Conditions))
		case *v1.Approval:
			row = append(row, approvalColumns(o, time.Now())...)
		case *v1.Lease:
			row = append(row, leaseColumns(o, time.Now())...)
		case *v1.Pane:
			state, updated := plain(o.Spec.State, 16), "-"
			if o.Spec.Kind == v1.PaneHTML {
				state = "-"
			}
			if o.Status.UpdatedAt != nil {
				updated = since(*o.Status.UpdatedAt) + " ago"
				if o.Stale(time.Now()) {
					updated += " (stale)"
				}
			}
			row = append(row, o.Spec.Silo, o.Spec.Pane, o.Spec.Kind, dash(state), updated)
		case *v1.SiloSet:
			inst := fmt.Sprint(o.Spec.Instances)
			if o.Spec.Standby > 0 {
				inst += fmt.Sprintf("+%d standby", o.Spec.Standby)
			}
			row = append(row, dash(o.InstanceSpec().From()), inst, fmt.Sprintf("%d/%d", o.Status.Ready, o.Spec.Instances), fmt.Sprint(o.Status.Updated))
		case *v1.Service:
			typ := o.Spec.TypeOrDefault()
			var ps []string
			for _, p := range o.Spec.Ports {
				proto := p.Protocol
				if proto == "" {
					proto = "TCP"
				}
				ps = append(ps, fmt.Sprintf("%d/%s", p.Port, proto))
			}
			row = append(row, typ, dash(o.Status.ClusterIP), dash(o.Status.LoadBalancerIP), strings.Join(ps, ","), fmt.Sprint(len(o.Status.Endpoints)), dash(o.Spec.Silo))
		case *v1.IP:
			row = append(row, ipRow(o)...)
		case *v1.IPSet:
			row = append(row, ipsetRow(o)...)
		case *v1.VMImage:
			var vs []string
			for _, v := range o.Spec.Versions {
				vs = append(vs, v.Name)
			}
			latest := "-"
			if n := len(o.Spec.Versions); n > 0 {
				latest = diskOf(o.Spec.Versions[n-1])
			}
			row = append(row, strings.Join(vs, ","), latest)
		case *v1.VolumeClaim:
			status := dash(o.Status.Phase)
			if o.Status.Resizing != "" {
				status += ", resizing " + dash(o.Status.Capacity) + "→" + o.Status.Resizing
				if o.Status.ResizeNote != "" {
					status += ", " + o.Status.ResizeNote
				}
			}
			row = append(row, o.Spec.Class, o.Spec.Size, dash(o.Status.Capacity), status, dash(o.Status.Volume))
		case *v1.StorageVolume:
			claim := "-"
			if r := o.Spec.ClaimRef; r != nil {
				claim = r.Namespace + "/" + r.Name
			}
			row = append(row, o.Spec.Class, o.Spec.Size, o.Reclaim(), dash(o.Status.Phase), claim, dash(o.Status.Host))
		case *v1.StorageClass:
			row = append(row, dash(o.Spec.Provider), dash(o.Spec.Driver), o.Reclaim())
		}
		row = append(row, age(m))
		_, _ = fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	return tw.Flush()
}

// ── delete, watch ────────────────────────────────────────────────────────────

func del(ctx context.Context, c *client.Client, o opts, stdin io.Reader, stdout io.Writer) error {
	if len(o.args) >= 1 && o.args[0] == "all" {
		return deleteAll(ctx, c, o, stdin, stdout)
	}
	if len(o.args) != 2 {
		return errors.New("delete needs KIND NAME (or all -n NAMESPACE: everything in it)")
	}
	k, err := resolveKind(ctx, c, o.args[0])
	if err != nil {
		return err
	}
	if k.Kind == "Namespace" && o.uid == "" && o.resourceVersion == "" && !o.confirmOff {
		return deleteNamespace(ctx, c, o, stdin, stdout) // with what is in it, after asking
	}
	ns := ""
	if k.Scope == v1.Namespaced {
		ns = defaultNS(o)
	}
	// By name, whatever has it; with --uid (and --resource-version), only the object the person
	// looked at (K-031): another one under the name, or that one changed since, is not deleted.
	// A conflict here is that refusal. It is not a race to retry.
	// --confirm-off is the confirmation a Host with silos still on it needs: the machine is off.
	pre := client.Precondition{UID: o.uid, ResourceVersion: o.resourceVersion}
	if o.confirmOff {
		if k.Kind != "Host" {
			return errors.New("--confirm-off is for deleting a host")
		}
		pre.ConfirmOff = true
	}
	if err := c.Delete(ctx, k.Kind, ns, o.args[1], pre); err != nil {
		return deleteRefusal(k.Kind, err)
	}
	_, _ = fmt.Fprintln(stdout, deletedLine(ctx, c, k.Kind, ns, o.args[1]))
	return nil
}

// deletedLine says what a delete that was accepted did: gone, or held by a finalizer until what
// holds it lets go (a claim a silo still uses), naming it and, where the object says why, why.
func deletedLine(ctx context.Context, c *client.Client, kind, ns, name string) string {
	what := strings.ToLower(kind) + "/" + name
	p, err := client.Path(kind, ns, name)
	if _, builtin := v1.Lookup(kind); !builtin { // a kind a KindDefinition made (a Session)
		var r v1.APIResource
		if r, err = c.Resolve(ctx, kind); err == nil {
			p = r.PathFor(ns, name)
		}
	}
	if err != nil {
		return what + " deleted"
	}
	b, err := c.Raw(ctx, http.MethodGet, p)
	if err != nil {
		return what + " deleted" // gone already (or unreadable now: the delete itself was accepted)
	}
	var held struct {
		Metadata struct {
			DeletionTimestamp *time.Time `json:"deletionTimestamp"`
			Finalizers        []string   `json:"finalizers"`
		} `json:"metadata"`
		Status struct {
			Message string `json:"message"`
		} `json:"status"`
	}
	if json.Unmarshal(b, &held) != nil || held.Metadata.DeletionTimestamp == nil || len(held.Metadata.Finalizers) == 0 {
		return what + " deleted"
	}
	line := what + " is being deleted, waiting on " + strings.Join(held.Metadata.Finalizers, ", ")
	if m := held.Status.Message; m != "" {
		line += ": " + m
	}
	return line
}

// execIn runs o.command in a silo, wiring this process's streams to it.
func execIn(ctx context.Context, c *client.Client, o opts, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if len(o.args) != 2 || len(o.command) == 0 {
		return 0, errors.New("exec needs a silo and a command: kvo exec silo NAME [-n NS] -- COMMAND")
	}
	if k, err := kindOf(o.args[0]); err != nil || k.Kind != "Silo" {
		return 0, errors.New("exec works on silos: kvo exec silo NAME -- COMMAND")
	}
	return c.Exec(ctx, defaultNS(o), o.args[1], o.command, stdin, stdout, stderr)
}

func watch(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) != 1 {
		return errors.New("watch needs KIND")
	}
	k, err := resolveKind(ctx, c, o.args[0])
	if err != nil {
		return err
	}
	ns := ""
	if k.Scope == v1.Namespaced && !o.all {
		ns = defaultNS(o)
	}
	l, err := c.List(ctx, k.Kind, ns)
	if err != nil {
		return err
	}
	ch, err := c.Watch(ctx, k.Kind, ns, l.Metadata.ResourceVersion)
	if err != nil {
		return err
	}
	line := func(typ string, raw json.RawMessage) error {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return err
		}
		m := obj.GetObjectMeta()
		name := m.Name
		if m.Namespace != "" {
			name = m.Namespace + "/" + m.Name
		}
		_, _ = fmt.Fprintf(stdout, "%s %-8s %s/%s  %s\n", time.Now().Format("15:04:05"), typ, strings.ToLower(k.Kind), name, summary(obj))
		return nil
	}
	for _, it := range l.Items { // what's there now, then every change
		if err := line("NOW", it); err != nil {
			return err
		}
	}
	for ev := range ch {
		if err := line(string(ev.Type), ev.Object); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return nil // stopped on purpose
	}
	return errors.New("watch ended by the server")
}

// readiness is a Ready condition in a table: yes, or why not.
func readiness(conds []meta.Condition) string {
	c := meta.FindCondition(conds, "Ready")
	switch {
	case c == nil:
		return "-"
	case c.Status == meta.ConditionTrue:
		return "yes"
	case c.Reason != "":
		return "no (" + c.Reason + ")"
	}
	return "no"
}

// recordFrom is who made a DNSRecord: "ingress/NAME", or "-" when a person wrote it.
func recordFrom(r *v1.DNSRecord) string {
	for _, o := range r.OwnerReferences {
		if o.Kind == "Ingress" && o.Controller {
			return "ingress/" + o.Name
		}
	}
	return "-"
}

// recordShown are a DNSRecord's types and values for the table: what it publishes, for a target
// (its address: "-" until it has one); its own, for TXT and CNAME.
func recordShown(r *v1.DNSRecord) (types, values string) {
	if r.Spec.Target == nil {
		return r.Spec.Type, strings.Join(r.Spec.Values, ",")
	}
	var ts, vs []string
	for _, p := range r.Status.Published {
		ts = append(ts, p.Type)
		vs = append(vs, p.Values...)
	}
	return dash(strings.Join(ts, ",")), dash(strings.Join(vs, ","))
}

// conditionShort is a condition in a column: yes, no (Reason), or - when it isn't there yet.
func conditionShort(conds []meta.Condition, typ string) string {
	c := meta.FindCondition(conds, typ)
	switch {
	case c == nil:
		return "-"
	case c.Status == meta.ConditionTrue:
		return "yes"
	case c.Reason != "":
		return "no (" + c.Reason + ")"
	}
	return "no"
}

// cpLoss is how a silo answers its host losing the control plane, for the wide table: "stops
// after 2m" for onControlPlaneLoss: Stop, "-" otherwise (it keeps running).
func cpLoss(a v1.Availability) string {
	if stops, after := a.StopsOnControlPlaneLoss(); stops {
		return "stops after " + shortDur(after)
	}
	return "-"
}

// shortDur writes 5m0s as 5m and 1h0m0s as 1h.
func shortDur(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
