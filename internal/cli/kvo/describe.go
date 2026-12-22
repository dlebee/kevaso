package kvo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

func describe(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) != 2 {
		return errors.New("describe needs KIND NAME")
	}
	k, err := resolveKind(ctx, c, o.args[0])
	if err != nil {
		return err
	}
	ns := ""
	if k.Scope == v1.Namespaced {
		ns = defaultNS(o)
	}
	obj := k.New()
	if err := c.Get(ctx, k.Kind, ns, o.args[1], obj); err != nil {
		return err
	}
	if err := describeWith(stdout, obj, loadNetEnv(ctx, c, obj)); err != nil {
		return err
	}
	switch o := obj.(type) {
	case *v1.Silo:
		if err := describeLeases(ctx, c, o, stdout); err != nil {
			return err
		}
		u, err := c.SiloUsage(ctx, o.Namespace, o.Name)
		writeSiloUsage(stdout, u, err)
	case *v1.Host:
		u, err := c.HostUsage(ctx, o.Name)
		writeHostUsage(stdout, u, err)
	}
	return nil
}

// describeObject writes an object for people: what it is, what it wants, how it's doing and why.
func describeObject(w io.Writer, obj meta.Object) error { return describeWith(w, obj, nil) }

// describeWith is describeObject with what the networking layouts read beside the object (the
// IPs a silo names, who holds an IP, a host's reservations): env may be nil.
func describeWith(w io.Writer, obj meta.Object, env *netEnv) error {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 2, ' ', 0)
	kv := func(indent int, k string, v any) {
		_, _ = fmt.Fprintf(tw, "%s%s:\t%v\n", strings.Repeat("  ", indent), k, v)
	}
	m := obj.GetObjectMeta()
	kv(0, "Name", m.Name)
	if m.Namespace != "" {
		kv(0, "Namespace", m.Namespace)
	}
	kv(0, "Labels", pairs(m.Labels))
	if m.CreationTimestamp != nil {
		kv(0, "Created", fmt.Sprintf("%s (%s ago)", m.CreationTimestamp.Local().Format("2006-01-02 15:04:05"), since(*m.CreationTimestamp)))
	}
	if m.DeletionTimestamp != nil {
		kv(0, "Deleting", fmt.Sprintf("since %s ago, waiting on %s", since(*m.DeletionTimestamp), dash(strings.Join(m.Finalizers, ", "))))
	}
	var conds []meta.Condition
	var tables []func()
	switch o := obj.(type) {
	case *v1.Unstructured:
		kv(0, "Kind", o.Kind+" ("+o.APIVersion+")")
		conds = unstructuredConditions(o)
		lines := describeFields(o)
		tables = append(tables, func() {
			for _, l := range lines {
				_, _ = fmt.Fprintln(tw, l)
			}
		})
	case *v1.HostDaemon:
		kv(0, "Provider", o.Spec.Provider+" "+dash(o.Spec.Version)+" (deleting it deletes this)")
		kv(0, "Side", o.Spec.Side)
		kv(0, "Host", o.Spec.Host)
		kv(0, "Runtime", dash(o.Spec.Runtime))
		kv(0, "Source", dash(o.Spec.Source))
		kv(0, "SHA256", dash(o.Spec.SHA256))
		kv(0, "State", dash(o.Status.State))
		if o.Status.Reason != "" || o.Status.Message != "" {
			kv(0, "Reason", dash(o.Status.Reason)+": "+dash(o.Status.Message))
		}
		if o.Spec.Side == v1.SideController {
			act := "no: a standby (the leader uses another copy, or none yet)"
			if o.Status.Active {
				act = "yes: the leader uses this copy"
			}
			kv(0, "Active", act)
		}
		if len(o.Status.Drivers) > 0 {
			kv(0, "Drivers", pairs(o.Status.Drivers))
		}
		if o.Status.ObservedSHA256 != "" && o.Status.ObservedSHA256 != o.Spec.SHA256 {
			kv(0, "Running", o.Status.ObservedSHA256+" (not the spec's yet)")
		}
		if o.Status.LastStart != nil {
			kv(0, "Last start", fmt.Sprintf("%s (%s ago)", o.Status.LastStart.Local().Format("2006-01-02 15:04:05"), since(*o.Status.LastStart)))
		}
	case *v1.Provider:
		kv(0, "Version", dash(o.Spec.Version))
		kv(0, "Drivers", dash(strings.Join(o.Spec.Drivers, ", ")))
		for _, side := range []string{v1.SideNode, v1.SideController} {
			if sd := o.Side(side); sd != nil {
				kv(0, strings.ToUpper(side[:1])+side[1:]+" side", dash(sd.Runtime))
			}
		}
		kv(0, "Nodes", fmt.Sprintf("%d/%d running", o.Status.Nodes.Running, o.Status.Nodes.Total))
		kv(0, "Controllers", fmt.Sprintf("%d/%d running, active on %s", o.Status.Controllers.Running, o.Status.Controllers.Total, dash(o.Status.ActiveHost)))
		if len(o.Status.DNS) > 0 {
			kv(0, "DNS", strings.Join(o.Status.DNS, ", "))
		}
		kv(0, "Per host", "kvo get hostdaemons (named "+o.Name+".SIDE.HOST)")
	case *v1.Silo:
		kv(0, "Runtime", o.Spec.Runtime)
		img := dash(o.Spec.From())
		if im := o.Status.Image; im != nil {
			if im.Ref != "" && im.Ref != o.Spec.From() {
				img += " → " + im.Ref
			}
			if im.Running != "" && im.Running != im.Ref {
				img += " (running " + im.Running + ": the update is on its way)"
			}
		}
		kv(0, sourceLabel(o.Spec), img)
		if c := o.Spec.Command(); len(c) > 0 {
			kv(0, "Command", strings.Join(c, " "))
		}
		describePull(kv, o, env)
		if o.Spec.Protected {
			kv(0, "Protected", "yes: its set's scale-in never removes it (kvo protect silo "+o.Name+" --off)")
		}
		if o.Spec.Exclusive {
			kv(0, "Exclusive", "at most one copy ever runs: updates stop-first, no automatic failover")
		}
		if set := ownerSet(o); set != "" {
			kv(0, "SiloSet", set+" (revision "+dash(o.Labels[v1.LabelRevision])+")")
		}
		kv(0, "Resources", resourcesLine(o.Spec.Runtime, o.Spec.Resources))
		disk := dash(o.Spec.Disk.Size)
		if o.Spec.Disk.Class != "" {
			disk += " (" + o.Spec.Disk.Class + ")"
		}
		kv(0, "Disk", disk)
		if p := o.Spec.Placement; p.Region != "" || p.Zone != "" {
			kv(0, "Placement", "region="+dash(p.Region)+" zone="+dash(p.Zone))
		}
		if len(o.Spec.Placement.HostSelector) > 0 {
			kv(0, "Host selector", pairs(o.Spec.Placement.HostSelector))
		}
		if len(o.Spec.Tolerations) > 0 {
			var ts []string
			for _, t := range o.Spec.Tolerations {
				ts = append(ts, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, t.Effect))
			}
			kv(0, "Tolerations", strings.Join(ts, ", "))
		}
		kv(0, "Phase", dash(o.Status.Phase))
		kv(0, "Host", dash(o.Status.Host))
		if line := restartLine(o); line != "" {
			kv(0, "Restart", line)
		}
		if o.Status.MovingFrom != "" {
			kv(0, "Moving from", o.Status.MovingFrom+" (it stops the silo and lets go first)")
		}
		canMove := o.Status.Movable // the scheduler's: yes/no and why (placement follows the address)
		if canMove == "" {
			canMove = "unknown"
		}
		kv(0, "Can move", canMove)
		kv(0, "On host loss", o.Policy())
		if stops, after := o.StopsOnControlPlaneLoss(); stops {
			kv(0, "On control-plane loss", "STOPS: the host stops this silo after "+shortDur(after)+" without the control plane (onControlPlaneLoss: Stop)")
		} else {
			kv(0, "On control-plane loss", "keeps running (onControlPlaneLoss: Continue)")
		}
		kv(0, "Silo IP", dash(o.Status.SiloIP))
		kv(0, "Silo IPv6", siloIPv6Line(o, env))
		st := o.Status.Service
		if len(o.Spec.Services) == 0 {
			kv(0, "Services", "none: no name, nothing reachable (a silo IP for its own traffic only)")
		} else {
			tables = append(tables, func() { writeSiloServices(tw, o, env) })
		}
		if len(o.Spec.Ports) > 0 {
			tables = append(tables, func() { writeSiloPorts(tw, o) })
		}
		if len(o.Spec.Services) > 0 {
			egress := dash(st.EgressIP)
			if src := o.Spec.Network.Egress.Source; src != nil && src.IP != "" {
				egress += " (ip: " + src.IP + ")"
			} else if src != nil && src.Own {
				egress += " (own)"
			}
			kv(0, "Egress IP", egress)
			egress6 := st.EgressIPv6
			if src := o.Spec.Network.Egress.Source; egress6 != "" && src != nil && src.IP != "" && env.ipFamily(o.Namespace, src.IP) == v1.FamilyIPv6 {
				egress6 += " (ip: " + src.IP + ")"
			}
			switch {
			case egress6 == "" && o.Status.Host == "":
				egress6 = "-"
			case egress6 == "":
				egress6 = "none (no IPv6 out on its worker)"
			}
			kv(0, "Egress IPv6", egress6)
			kv(0, "In and out", st.AddressesLine())
			if st.IP != "" {
				kv(0, "IP", st.IP+" (kvo describe ip "+st.IP+")")
			}
			if len(st.NodePorts) > 0 {
				var ps []string
				for _, p := range st.NodePorts {
					ps = append(ps, fmt.Sprintf("%s %d → host port %d", p.Name, p.Port, p.NodePort))
				}
				kv(0, "Node ports", strings.Join(ps, ", ")+" (from "+strings.Join(st.SourceRanges, ", ")+")")
			}
			if st.Announce {
				kv(0, "Announced", "the load-balancer IP is routed to the silo's host (BGP)")
			}
			tables = append(tables, func() { writeServiceTraffic(tw, o) })
		}
		tables = append(tables, func() { writeProbes(tw, o) })
		if len(o.Spec.Volumes) > 0 {
			got := map[string]v1.VolumeStatus{}
			for _, vs := range o.Status.Volumes {
				got[vs.Name] = vs
			}
			vols := o.Spec.Volumes
			tables = append(tables, func() {
				_, _ = fmt.Fprintln(tw, "Volumes:")
				_, _ = fmt.Fprintln(tw, "  NAME	CLAIM	CLASS	SIZE	MOUNT	WHERE	STATE")
				for _, v := range vols {
					class := v.Class
					if class == "" {
						class = v1.VolumeLocal
					}
					where, state, size := "on the host", "-", dash(v.Size)
					if vs, ok := got[v.Name]; ok {
						if vs.SizeNotEnforced {
							size += " (not enforced)"
						}
						where = dash(vs.Region)
						if vs.Handle != "" {
							where += " #" + vs.Handle
						}
						switch {
						case vs.Mounted:
							state = "mounted on " + vs.AttachedTo
						case vs.AttachedTo != "":
							state = "attached to " + vs.AttachedTo
						case vs.Message != "":
							state = vs.Message
						}
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.Name, dash(v.Claim), class, size, v.MountPath, where, state)
				}
			})
		}
		for i, line := range secretLines(&o.Spec) {
			label := ""
			if i == 0 {
				label = "Secrets"
			}
			_, _ = fmt.Fprintf(tw, "%s:\t%s\n", label, line)
		}
		if c := meta.FindCondition(o.Status.Conditions, "SecretsDelivered"); c != nil && c.Reason == v1.ReasonEnvResetPending {
			kv(0, "Pending", "changed env secrets wait for a reset: kvo reset silo "+o.Name+" -n "+o.Namespace+" (makes the sandbox again, wiping it)")
		}
		if o.Spec.Panes.On() {
			sandbox := o.Spec.Runtime == "openshell" || o.Spec.Runtime == "openshell-container"
			how := "the silo pushes them (curl -fsS -H '" + v1.EndpointHeader + ": 1' -H 'Content-Type: application/json' --data-binary @FILE http://" + v1.EndpointAddress + "/v1/panes)"
			if sandbox {
				how = "the silo pushes them (curl -fsS -H '" + v1.EndpointHeader + ": 1' -H \"" + v1.TokenHeader + ": $" + v1.TokenEnv + "\" -H 'Content-Type: application/json' --data-binary @FILE https://" + v1.SandboxEndpointAddress + ":" + fmt.Sprint(v1.SandboxEndpointPort) + "/v1/panes)"
			}
			kv(0, "Panes", how)
		}
		if env != nil && env.egress != nil {
			kv(0, "Egress", egressLine(v1.EgressOf(o, env.egress)))
		}
		kv(0, "OpenShell policies", dash(strings.Join(o.Spec.OpenShellPolicies, ", ")))
		conds = o.Status.Conditions
		if o.Spec.Init != nil && len(o.Spec.Init.Steps) > 0 {
			tables = append(tables, func() {
				_, _ = fmt.Fprintln(tw, "Init steps:")
				_, _ = fmt.Fprintln(tw, "  NAME\tSTATE\tEXIT\tDURATION")
				got := map[string]v1.StepStatus{}
				for _, st := range o.Status.Init {
					got[st.Name] = st
				}
				for _, step := range o.Spec.Init.Steps {
					st, ok := got[step.Name]
					if !ok {
						st = v1.StepStatus{State: "Pending"}
					}
					exit := "-"
					if st.ExitCode != nil {
						exit = fmt.Sprint(*st.ExitCode)
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", step.Name, st.State, exit, dash(st.Duration))
				}
			})
		}
		if len(o.Spec.Daemons) > 0 {
			tables = append(tables, func() {
				_, _ = fmt.Fprintln(tw, "Daemons:")
				_, _ = fmt.Fprintln(tw, "  NAME\tSTATE\tRESTARTS\tLAST EXIT")
				got := map[string]v1.DaemonStatus{}
				for _, st := range o.Status.Daemons {
					got[st.Name] = st
				}
				for _, d := range o.Spec.Daemons {
					st, ok := got[d.Name]
					if !ok {
						st.State = "Pending"
					}
					exit := "-"
					if st.ExitCode != nil {
						exit = fmt.Sprint(*st.ExitCode)
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%d\t%s\n", d.Name, st.State, st.Restarts, exit)
				}
			})
		}
		if len(o.Spec.Upkeep) > 0 {
			tables = append(tables, func() {
				_, _ = fmt.Fprintln(tw, "Upkeep:")
				_, _ = fmt.Fprintln(tw, "  NAME\tEVERY\tSTATE\tLAST CHECK\tMESSAGE")
				got := map[string]v1.UpkeepStatus{}
				for _, st := range o.Status.Upkeep {
					got[st.Name] = st
				}
				for _, u := range o.Spec.Upkeep {
					st, ok := got[u.Name]
					if !ok {
						st.State = "Pending"
					}
					last := "-"
					if st.LastCheck != nil {
						last = since(*st.LastCheck) + " ago"
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", u.Name, u.Every, st.State, last, dash(st.Message))
				}
			})
		}
	case *v1.Host:
		internal := dash(o.Internal())
		if o.Spec.InternalIP == "" && o.Internal() != "" {
			internal += " (the provider's private address)"
		}
		kv(0, "Internal IP", internal)
		kv(0, "External IP", dash(o.External()))
		ipv6 := o.ExternalIPv6()
		switch {
		case ipv6 != "":
		case o.Spec.Components.Worker == nil:
			// A host's worker finds its IPv6 address: with no worker nothing looked, and silos
			// never run here, so "no global IPv6 address" would be a guess.
			ipv6 = "not detected: this host runs no worker, which is what finds it (set spec.externalIPv6 if it has one)"
		default:
			ipv6 = "none: IPv4 only (no global IPv6 address; set spec.externalIPv6 if it has one)"
		}
		kv(0, "External IPv6", ipv6)
		kv(0, "Mesh IP", dash(o.Status.Network.MeshIP))
		kv(0, "Silo subnets", hostSubnets(o))
		tables = append(tables, func() { writeHostAddresses(tw, o, env) })
		dnsOn := "its silos and the mesh"
		for _, n := range o.Spec.Network.DNS {
			dnsOn += ", its " + n + " IP"
		}
		kv(0, "Names answered on", dnsOn)
		kv(0, "Region", dash(o.Spec.Region))
		kv(0, "Zone", dash(o.Spec.Zone))
		if p := o.Status.Provider; p != nil {
			priv := ""
			if p.PrivateAddress != "" {
				priv = ", private " + p.PrivateAddress
			}
			kv(0, "Provider", fmt.Sprintf("%s (#%s in %s%s)", p.Name, p.ID, p.Region, priv))
		}
		if o.Spec.Unschedulable {
			kv(0, "Schedulable", "no (cordoned)")
		}
		kv(0, "Firewall", hostFirewall(o))
		var comps []string
		if o.Spec.Components.ControlPlane != nil {
			comps = append(comps, "control-plane")
		}
		if o.Spec.Components.Worker != nil {
			comps = append(comps, "worker")
		}
		kv(0, "Components", dash(strings.Join(comps, ", ")))
		if wk := o.Spec.Components.Worker; wk != nil {
			var ts []string
			for _, t := range wk.Taints {
				ts = append(ts, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, t.Effect))
			}
			kv(0, "Taints", dash(strings.Join(ts, ", ")))
			a := o.Status.Allocatable
			kv(0, "Allocatable", fmt.Sprintf("%d CPU, %s memory", a.CPU, dash(a.Memory)))
			tables = append(tables, func() {
				_, _ = fmt.Fprintln(tw, "Runtimes:")
				_, _ = fmt.Fprintln(tw, "  NAME\tSTATE\tVERSION\tMESSAGE")
				for _, r := range wk.Runtimes {
					st, ok := o.Status.Runtimes[r.Name]
					if !ok {
						st = v1.RuntimeStatus{State: "-"}
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", r.Name, st.State, dash(st.Version), dash(st.Message))
				}
			})
		}
		if hb := o.Status.LastHeartbeat; hb != nil {
			kv(0, "Last heartbeat", since(*hb)+" ago")
		}
		conds = o.Status.Conditions
	case *v1.Namespace:
		kv(0, "Status", dash(o.Status.Phase))
	case *v1.Ingress:
		kv(0, "Class", o.Spec.IngressClass)
		kv(0, "Hosts", strings.Join(o.Spec.Hosts, ", "))
		switch t := o.Spec.TLS; {
		case t.None:
			kv(0, "TLS", "none: plain HTTP")
		case t.SecretName != "":
			kv(0, "TLS", "your certificate, in secret "+t.SecretName)
		case t.Issuer != "":
			kv(0, "TLS", "a certificate from issuer "+t.Issuer+" ("+dash(o.Status.Certificate)+")")
		default:
			kv(0, "TLS", "a certificate from the cluster's default issuer for the class ("+dash(o.Status.Certificate)+")")
		}
		for i, r := range o.Spec.Rules {
			label := ""
			if i == 0 {
				label = "Routes"
			}
			path := r.Path
			if path == "" {
				path = "/"
			}
			_, _ = fmt.Fprintf(tw, "%s:\t%s → service %s, port %s\n", label, path, r.Service.Name, r.Service.Port)
		}
		kv(0, "Address", dash(o.Status.Address)+"  (point the hosts' DNS here)")
		kv(0, "Certificate", dash(o.Status.Certificate))
		conds = o.Status.Conditions
	case *v1.DNSRecord:
		if t := o.Spec.Target; t != nil {
			kv(0, "Record", v1.NormalizeDNS(o.Spec.Name))
			kv(0, "Target", t.String()+"  (its outside address: A for IPv4, AAAA for IPv6)")
		} else {
			kv(0, "Record", v1.NormalizeDNS(o.Spec.Name)+" "+o.Spec.Type)
			kv(0, "Values", strings.Join(o.Spec.Values, ", "))
		}
		kv(0, "TTL", fmt.Sprintf("%ds", o.Spec.TTLOrDefault()))
		kv(0, "Provider", o.Spec.Provider)
		kv(0, "Made by", recordFrom(o))
		if ps := o.Status.Published; len(ps) == 0 {
			kv(0, "Published", "nothing")
		} else {
			var sets []string
			for _, p := range ps {
				sets = append(sets, p.Type+" → "+strings.Join(p.Values, ", "))
			}
			kv(0, "Published", fmt.Sprintf("%s %s (%s, ttl %ds)", ps[0].Name, strings.Join(sets, "; "), ps[0].Provider, ps[0].TTL))
		}
		conds = o.Status.Conditions
	case *v1.Certificate:
		kv(0, "Hosts", strings.Join(o.Spec.Hosts, ", "))
		kv(0, "Issuer", o.Spec.Issuer)
		kv(0, "Secret", o.Spec.SecretName)
		if o.Status.NotAfter != nil {
			kv(0, "Valid", o.Status.NotBefore.Local().Format("2006-01-02")+" to "+o.Status.NotAfter.Local().Format("2006-01-02"))
			kv(0, "Renews after", o.Status.RenewAfter.Local().Format("2006-01-02"))
		}
		if o.Status.NextAttempt != nil {
			kv(0, "Next try", fmt.Sprintf("%s (failed %d times in a row)", o.Status.NextAttempt.Local().Format("15:04:05"), o.Status.FailedAttempts))
		}
		conds = o.Status.Conditions
	case *v1.Secret:
		typ := o.Spec.Type
		if typ == "" {
			typ = v1.SecretOpaque
		}
		kv(0, "Type", typ)
		if typ == v1.SecretRegistry {
			kv(0, "Registry", o.Spec.Server+" as "+o.Spec.Username)
		}
		if o.Status.Version == 0 {
			kv(0, "Value", "none yet")
		} else {
			kv(0, "Value", fmt.Sprintf("version %d, %d bytes, set %s ago", o.Status.Version, o.Status.Size, since(*o.Status.UpdatedAt)))
			kv(0, "Keys", keysLine(o.Status.Keys))
		}
		if o.Readable() {
			kv(0, "Readable", "yes, with read-value (kvo get secret "+o.Name+" --reveal --key KEY, or --key \"*\")")
		} else {
			kv(0, "Readable", "no: write-only, only silos can use it")
		}
		if typ == v1.SecretRegistry {
			kv(0, "Used by", "hosts' agents, to pull the images of silos placed on them: never a silo itself")
		}
		var modes []string
		for _, m := range v1.Deliveries {
			if o.Allows(m) {
				modes = append(modes, m)
			}
		}
		kv(0, "Delivery allowed", strings.Join(modes, ", "))
		if o.Status.PublicKey != "" {
			kv(0, "Public key", o.Status.PublicKey)
		}
		if e := o.Spec.ExpiresAt; e != nil {
			left := time.Until(*e)
			note := "in " + since(time.Now().Add(-left))
			if left < 0 {
				note = "EXPIRED " + since(*e) + " ago"
			} else if left < 7*24*time.Hour {
				key := "KEY" // stdin gives one key: the one there is, else the one to renew
				if len(o.Status.Keys) == 1 {
					key = o.Status.Keys[0]
				}
				note += ": renew it soon (kvo secret set " + o.Name + " --from-file " + key + "=-)"
			}
			kv(0, "Expires", note)
		}
	case *v1.OpenShellPolicy:
		for i, rule := range o.Spec.NetworkPolicies {
			label := ""
			if i == 0 {
				label = "Network policies"
			}
			bins := "every binary"
			if len(rule.Binaries) > 0 {
				var paths []string
				for _, b := range rule.Binaries {
					paths = append(paths, b.Path)
				}
				bins = strings.Join(paths, ", ")
			}
			_, _ = fmt.Fprintf(tw, "%s:\t%s (%d endpoints, %s)\n", label, rule.Name, len(rule.Endpoints), bins)
			for _, e := range rule.Endpoints {
				extra := ""
				if e.Protocol != "" {
					extra += " " + e.Protocol
				}
				if e.Path != "" {
					extra += " " + e.Path
				}
				if e.Access != "" {
					extra += " " + e.Access
				}
				_, _ = fmt.Fprintf(tw, "\t  %s:%d%s\n", e.Host, e.Port, extra)
			}
		}
	case *v1.EgressPolicy:
		sel := "every silo of the namespace"
		if len(o.Spec.SiloSelector) > 0 {
			sel = pairs(o.Spec.SiloSelector)
		}
		kv(0, "Silos", sel)
		if len(o.Spec.Egress) == 0 {
			kv(0, "Egress", "nothing outside the cluster")
		}
		for i, e := range o.Spec.Egress {
			label := ""
			if i == 0 {
				label = "Egress"
			}
			_, _ = fmt.Fprintf(tw, "%s:\t%s\n", label, egressRuleLine(e))
		}
	case *v1.IP:
		conds = o.Status.Conditions
		describeIPInto(kv, o, env)
	case *v1.IPSet:
		conds = o.Status.Conditions
		tables = append(tables, describeIPSetInto(kv, tw, o, env))
	case *v1.SiloSet:
		conds = o.Status.Conditions
		if o.Spec.IPs != "" {
			kv(0, "IPs", "instance i takes member i of ipset "+o.Spec.IPs+" (hostPort: { own: true }; kvo describe ipset "+o.Spec.IPs+")")
		}
		kv(0, sourceLabel(o.InstanceSpec()), dash(o.InstanceSpec().From()))
		kv(0, "Runtime", o.Spec.Template.Runtime)
		kv(0, "Instances", fmt.Sprintf("%d wanted, %d ready, %d on revision %s", o.Spec.Instances, o.Status.Ready, o.Status.Updated, dash(o.Status.Revision)))
		if o.Spec.Standby > 0 || o.Status.Standby > 0 {
			kv(0, "Standby", fmt.Sprintf("%d wanted, %d there", o.Spec.Standby, o.Status.Standby))
		}
		unavail, surge := o.Limits()
		policy := o.Spec.UpgradePolicy
		if policy == "" {
			policy = v1.UpgradeManual
		}
		how := fmt.Sprintf("%s; at most %d not ready at a time", policy, unavail)
		if surge > 0 {
			how += fmt.Sprintf(", %d extra started first", surge)
		}
		if o.Spec.Template.Exclusive {
			how += "; exclusive: one at a time, stop-first"
		}
		if stops, after := o.Spec.Template.Availability.StopsOnControlPlaneLoss(); stops {
			kv(0, "On control-plane loss", "instances STOP after "+shortDur(after)+" without the control plane (onControlPlaneLoss: Stop)")
		}
		kv(0, "Upgrades", how)
		scaleIn := o.Spec.ScaleInPolicy
		if scaleIn == "" {
			scaleIn = v1.NewestFirst
		}
		kv(0, "Scale-in", scaleIn+" (not ready ones first; protected ones never)")
		if o.Spec.Spread != "" {
			kv(0, "Spread", "by "+o.Spec.Spread)
		}
	case *v1.Service:
		conds = o.Status.Conditions
		typ := o.Spec.TypeOrDefault()
		if l := o.Spec.LoadBalancer; l != nil {
			typ += " (" + l.Provider + ")"
		}
		if o.OfSilo() { // one of a silo's services: it shows the silo's, and is changed on the silo
			if w := o.Spec.HostPort; w != nil && typ == v1.ServiceHostPort {
				typ += " (" + hostPortWay(*w) + ")"
			}
			kv(0, "Type", typ)
			kv(0, "Silo", o.Spec.Silo+" (one of its spec.services: change it on the silo)")
		} else {
			kv(0, "Type", typ)
			kv(0, "Selector", pairs(o.Spec.Selector))
		}
		kv(0, "Name", dash(o.Status.Name))
		if !o.OfSilo() {
			kv(0, "Cluster IP", dash(o.Status.ClusterIP))
		}
		if o.Spec.Type == v1.ServiceLoadBalancer {
			kv(0, "Load-balancer IP", dash(o.Status.LoadBalancerIP))
			if o.Status.LoadBalancerIPv6 != "" {
				kv(0, "Load-balancer IPv6", o.Status.LoadBalancerIPv6)
			}
		}
		nps := map[string]int{}
		for _, np := range o.Status.NodePorts {
			nps[np.Name] = np.NodePort
		}
		var ps []string
		for _, p := range o.Spec.Ports {
			proto, target := p.Protocol, p.TargetPort
			if proto == "" {
				proto = "TCP"
			}
			if target == "" {
				target = p.Name
			}
			x := fmt.Sprintf("%s %d/%s → each silo's port %s", p.Name, p.Port, proto, target)
			if o.OfSilo() {
				x = fmt.Sprintf("%s %d/%s → the silo's port %s", p.Name, p.Port, proto, target)
			}
			if np := nps[p.Name]; np > 0 {
				x += fmt.Sprintf(" (node port %d)", np)
			}
			ps = append(ps, x)
		}
		kv(0, "Ports", strings.Join(ps, ", "))
		rw := o.Spec.RouteWhen
		if rw == "" {
			rw = "not stated (running, for silos without a readiness probe)"
		}
		kv(0, "Route when", rw)
		eps, held := o.Status.Endpoints, o.Status.Held
		tables = append(tables, func() {
			_, _ = fmt.Fprintf(tw, "Endpoints:\t%d routed, %d held\n", len(eps), len(held))
			if len(eps)+len(held) > 0 {
				_, _ = fmt.Fprintln(tw, "  SILO\tHOST\tSILO IP\tPORTS\tTRAFFIC")
				row := func(ep v1.ServiceEndpoint, state string) {
					var tp []string
					for _, p := range ep.Ports {
						tp = append(tp, fmt.Sprintf("%s→%d", p.Name, p.NodePort))
					}
					_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", ep.Silo, ep.Host, ep.SiloIP, strings.Join(tp, ","), state)
				}
				for _, ep := range eps {
					row(ep, "routed")
				}
				for _, ep := range held {
					row(ep, heldText(ep))
				}
			}
		})
	case *v1.VMImage:
		vs := o.Spec.Versions
		tables = append(tables, func() {
			_, _ = fmt.Fprintln(tw, "Versions:")
			_, _ = fmt.Fprintln(tw, "  NAME\tDISK")
			for _, v := range vs {
				_, _ = fmt.Fprintf(tw, "  %s\t%s\n", v.Name, diskOf(v))
			}
		})
	}
	for _, t := range tables {
		t()
	}
	if len(conds) > 0 {
		_, _ = fmt.Fprintln(tw, "Conditions:")
		_, _ = fmt.Fprintln(tw, "  TYPE\tSTATUS\tREASON\tSINCE\tMESSAGE")
		for _, cd := range conds {
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", cd.Type, cd.Status, dash(cd.Reason), since(cd.LastTransitionTime), dash(cd.Message))
		}
	}
	return tw.Flush()
}

func pairs(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k+"="+m[k])
	}
	return strings.Join(out, ", ")
}

func portList(ps []v1.PortRange) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ",")
}

// egressRuleLine is one egress rule for describe: what, which ports, and what enforces it.
func egressRuleLine(e v1.EgressRule) string {
	ports := "all ports"
	if len(e.Ports) > 0 {
		ports = "port " + strings.Join(e.Ports, ",")
	}
	protos := "tcp"
	if len(e.Protocols) > 0 {
		protos = strings.Join(e.Protocols, "+")
	}
	how := "host firewall"
	if pe, err := e.Parse(); err == nil && pe.Host != "" {
		how, ports = "egress gate, by TLS name", "port "+portList(pe.Ports)
	}
	return fmt.Sprintf("%s %s %s (%s)", protos, e.To, ports, how)
}

// egressLine is what a silo may reach outside the cluster, for describe.
func egressLine(eg v1.SiloEgress) string {
	if !eg.Restricted {
		return "anything outside the cluster (no egress policy selects it)"
	}
	if len(eg.Rules) == 0 {
		return "nothing outside the cluster (egress policy " + strings.Join(eg.Policies, ", ") + ")"
	}
	var to []string
	for _, r := range eg.Rules {
		to = append(to, r.To)
	}
	return "only " + strings.Join(to, ", ") + " (egress policy " + strings.Join(eg.Policies, ", ") + ")"
}

// secretLines are a silo's secrets for describe, one per entry: what, and how it reaches the silo.
func secretLines(sp *v1.SiloSpec) []string {
	var out []string
	flag := " — FLAGGED: leaks into child processes, dumps, logs and an agent's context; on docker and podman, also in the engine's container config (inspect)"
	for _, e := range sp.Env {
		if r := e.ValueFrom.SecretKeyRef; r != nil {
			out = append(out, fmt.Sprintf("%s (key %s): env %s%s", r.Name, r.Key, e.Name, flag))
		}
	}
	for _, e := range sp.EnvFrom {
		if e.SecretRef != nil {
			out = append(out, fmt.Sprintf("%s (every key): env %s for each key%s", e.SecretRef.Name, v1.EnvFromName(e.Prefix, "KEY"), flag))
		}
	}
	for _, e := range sp.Secrets {
		name := e.Name + " (key " + e.Key + ")"
		if e.Key == "" {
			name = e.Name + " (every key)"
		}
		file := func() string {
			if e.Key == "" {
				return strings.TrimSuffix(e.FilePathOn(sp.Runtime, "KEY"), "/KEY") + "/ (a folder, a file per key)"
			}
			return e.FilePathOn(sp.Runtime, e.Key)
		}
		var how string
		sandbox := sp.Runtime == "openshell" || sp.Runtime == "openshell-container"
		sandboxEP := fmt.Sprintf("https://%s:%d", v1.SandboxEndpointAddress, v1.SandboxEndpointPort)
		switch e.Delivery() {
		case v1.DeliverBroker:
			p := e.Name + "/" + e.Key
			if e.Key == "" {
				p = e.Name + "/KEY or /v1/secrets/" + e.Name + "/* for every key"
			}
			how = "broker: the silo fetches it when needed (curl -fsS -H '" + v1.EndpointHeader + ": 1' http://" + v1.EndpointAddress + "/v1/secrets/" + p + ")"
			if sandbox {
				how = "broker: the silo fetches it when needed (curl -fsS -H '" + v1.EndpointHeader + ": 1' -H \"" + v1.TokenHeader + ": $" + v1.TokenEnv + "\" " + sandboxEP + "/v1/secrets/" + p + ")"
			}
		case v1.DeliverFile:
			how = "file: " + file() + " (tmpfs, written by the host, rewritten on rotation)"
		case v1.DeliverOnce:
			how = "once: " + file() + " (tmpfs, written by the host at each start, removed after its first read)"
		case v1.DeliverSign:
			name = e.Name
			how = "sign: the silo asks for signatures; the key never leaves Kevaso"
		case v1.DeliverProxy, v1.DeliverIntercept:
			to := v1.InjectTarget{}
			if e.To != nil {
				to = *e.To
			}
			switch {
			case e.Delivery() == v1.DeliverProxy && sandbox:
				how = fmt.Sprintf("proxy: requests to %s/proxy/%s/PATH (header %s: $%s) get %s: %s added and go to https://%s/PATH; never in the silo",
					sandboxEP, to.Host, v1.TokenHeader, v1.TokenEnv, to.HeaderOrDefault(), to.FormatOrDefault(), to.Host)
			case e.Delivery() == v1.DeliverProxy:
				how = fmt.Sprintf("proxy: plain HTTP to the egress proxy (HTTP_PROXY=http://%[1]s:%[2]d, the base URL http://%[1]s:%[2]d/proxy/%[3]s, or http://%[1]s:%[2]d with Host: %[3]s) gets %[4]s: %[5]s added for https://%[3]s; never in the silo",
					v1.ProxyAddress, v1.ProxyPort, to.Host, to.HeaderOrDefault(), to.FormatOrDefault())
			default:
				how = fmt.Sprintf("intercept: the silo's own HTTPS to %s gets %s: %s added by the egress gate (its own CA, for %s only, in the silo's trust store); never in the silo",
					to.Host, to.HeaderOrDefault(), to.FormatOrDefault(), to.Host)
			}
		}
		if e.NeedsApproval() {
			how += "; each use waits for a person's yes"
		}
		out = append(out, name+": "+how)
	}
	if len(out) == 0 {
		out = append(out, "-")
	}
	return out
}

// keysLine lists a secret's keys for describe.
func keysLine(keys []string) string { return strings.Join(keys, ", ") }

func ownerSet(s *v1.Silo) string {
	for _, r := range s.OwnerReferences {
		if r.Kind == "SiloSet" && r.Controller {
			return r.Name
		}
	}
	return ""
}

// resourcesLine is describe's Resources: requests and limits, and what they come to on this
// runtime (a VM's size, a container's caps, or best effort).
func resourcesLine(rt string, r v1.Resources) string {
	list := func(l v1.ResourceList) string {
		return "cpu " + dash(string(l.CPU)) + ", memory " + dash(string(l.Memory))
	}
	if v1.VMRuntime(rt) {
		req := r.Requested()
		return fmt.Sprintf("requests %s (a VM of %d vCPU, %s)", list(r.Requests), kri.VCPUs(req.CPU), v1.FormatBytes(req.Memory))
	}
	if r.Requests == (v1.ResourceList{}) && r.Limits == (v1.ResourceList{}) {
		return "none (best effort: nothing reserved, no cap)"
	}
	line := "requests " + list(r.Requests) + "; limits " + list(r.Limits)
	if lim := r.Limited().CPU; v1.WholeCPUs(rt) && lim%1000 != 0 {
		line += fmt.Sprintf(" (%s gives whole CPUs: its CPU limit rounds up to %d)", rt, kri.VCPUs(lim))
	}
	return line
}

// restartLine is describe's Restart: the last kvo restart, done or waiting ("" for none asked).
func restartLine(s *v1.Silo) string {
	if s.Spec.Restart == "" {
		return ""
	}
	if s.RestartDue() {
		return "asked " + s.Spec.Restart + ": waiting for its host to restart it"
	}
	return "done (asked " + s.Spec.Restart + ")"
}

// hostFirewall is a host's own firewall (ADR 0015): off as its spec says, or on and how its agent
// says it went.
func hostFirewall(h *v1.Host) string {
	if !h.FirewallIsOn() {
		return "off (spec.firewall.mode: off): Kevaso keeps no rules of its own on this host; never recommended, even on a private network"
	}
	var extra string
	if f := h.Spec.Firewall; f != nil {
		var allow []string
		for _, a := range f.Allow {
			allow = append(allow, fmt.Sprintf("%s/%s from %s", a.Port, strings.ToLower(a.Protocol), strings.Join(a.From, ",")))
		}
		if len(allow) > 0 {
			extra += "; allows " + strings.Join(allow, "; ")
		}
		if len(f.Trust) > 0 {
			extra += "; trusts " + strings.Join(f.Trust, ", ")
		}
	}
	c := meta.FindCondition(h.Status.Conditions, v1.ConditionHostFirewall)
	switch {
	case c == nil:
		return "on (not reported yet)" + extra
	case c.Status == meta.ConditionTrue:
		return "on: " + c.Message + extra
	}
	return fmt.Sprintf("on, not applied: %s: %s%s", c.Reason, c.Message, extra)
}

// hostPortWay is where a HostPort service arrives, as a person reads it.
func hostPortWay(w v1.HostPortSource) string {
	switch {
	case w.IP != "":
		return "ip " + w.IP
	case w.Own:
		return "own"
	case w.Worker != "":
		return "worker: " + w.Worker
	}
	return "worker: " + v1.NetworkExternal
}
