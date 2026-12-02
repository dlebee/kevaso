package kvoadm

// kvoadm worker install --host [NAME=][USER@]ADDRESS[:PORT] --kevasod PATH [flags]
//
// A machine that runs silos. kvoadm looks at the machine first, then proposes runtimes and
// storage from what it found (detect.go). In a terminal it asks for what the flags left out
// (the runtimes, the storage, the name), every question has a flag, and with no terminal it
// never asks: it takes what it proposes. At the end it prints the full command that does the
// same with no question.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"
	"golang.org/x/term"
)

const workerInstallUsage = "kvoadm worker install --host [NAME=][USER@]ADDRESS[:PORT] --kevasod PATH [--runtime NAME]… [--storage-device /dev/DISK | --loop-storage SIZE] [--region R] [--zone Z] [--label KEY=VALUE]… [--behind-nat] [--firewall=off] [--server URL] [--internal-ip IP] [--external-ip IP] [--host-key SHA256:…]"

// workerCmd dispatches kvoadm worker install.
func workerCmd(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] != "install" {
		return errors.New(workerInstallUsage)
	}
	o, err := parseWorkerInstall(args[1:])
	if err != nil {
		return err
	}
	return hostAdd(ctx, o, stdin, out)
}

// parseWorkerInstall reads kvoadm worker install's flags: the machine is --host, one of them,
// and the rest are worker install's. Pure.
func parseWorkerInstall(args []string) (HostAddOptions, error) {
	var rest, hosts []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--host":
			if i+1 >= len(args) {
				return HostAddOptions{}, errors.New("--host needs a value: [NAME=][USER@]ADDRESS[:PORT]")
			}
			i++
			hosts = append(hosts, args[i])
		case "--install", "--state-only", "--db-only":
			return HostAddOptions{}, fmt.Errorf("%s isn't a worker install flag: a worker runs silos; system nodes are added with kvoadm system add", args[i])
		default:
			rest = append(rest, args[i])
		}
	}
	switch len(hosts) {
	case 0:
		return HostAddOptions{}, fmt.Errorf("which machine? give --host [NAME=][USER@]ADDRESS[:PORT]\n%s", workerInstallUsage)
	case 1:
	default:
		return HostAddOptions{}, fmt.Errorf("one --host at a time (got %s): each worker has its own runtimes and storage, so each gets its own kvoadm worker install", strings.Join(hosts, ", "))
	}
	a, err := parseHostArg(hosts[0])
	if err != nil {
		return HostAddOptions{}, err
	}
	if strings.Contains(hosts[0], ",") {
		for _, p := range strings.Split(hosts[0], ",")[1:] {
			if p == "full" || p == "db-only" {
				return HostAddOptions{}, fmt.Errorf("--host %s: %s is a system node's role: a worker has none (system nodes are added with kvoadm system add)", hosts[0], p)
			}
		}
	}
	if a.Name != "" {
		rest = append(rest, "--name", a.Name)
	}
	if a.InternalIP != "" {
		rest = append(rest, "--internal-ip", a.InternalIP)
	}
	if a.ExternalIP != "" {
		rest = append(rest, "--external-ip", a.ExternalIP)
	}
	if a.HostKey != "" {
		rest = append(rest, "--host-key", a.HostKey)
	}
	if a.Region != "" {
		rest = append(rest, "--region", a.Region)
	}
	if a.Zone != "" {
		rest = append(rest, "--zone", a.Zone)
	}
	if a.portGiven {
		rest = append(rest, "--ssh-port", strconv.Itoa(a.Port))
	}
	o, err := parseHostAdd(append(rest, a.User+"@"+a.Address))
	if err != nil {
		return o, err
	}
	o.Install = "worker"
	return o, nil
}

// terminalOf reports whether stdin is a terminal a question can be asked on.
func terminalOf(stdin io.Reader) (*os.File, bool) {
	f, ok := stdin.(*os.File)
	return f, ok && term.IsTerminal(int(f.Fd()))
}

// workerPlan is what planWorker settled: what was detected, and what was asked.
type workerPlan struct {
	Choices []RuntimeChoice
	Storage StorageChoice
	Asked   bool
}

// planWorker fills in what worker install's flags left out, from what's on the machine: the
// runtimes (what detection proposes), the storage (an empty disk if there is one, else a file at
// the default path, when a microVM runtime is chosen and the machine has no volume group), and,
// in a terminal, the name. In a terminal each is a question with the proposal as its answer;
// with no terminal nothing is asked, and no disk is taken: an empty one is named, and silo disks
// go in the file. A runtime given by flag that the machine can't run is refused, with why.
func planWorker(o *HostAddOptions, facts map[string]string, askName bool, stdin io.Reader, out io.Writer) (workerPlan, error) {
	p := workerPlan{Choices: DetectRuntimes(facts)}
	mac := facts["os_id"] == "macos"
	tty, interactive := terminalOf(stdin)
	storageGiven := o.LoopStorage != "" || o.StorageDevice != ""
	// Storage is proposed for the runtimes proposed; it's settled again once they are chosen.
	rts := o.Runtimes
	if !o.runtimesGiven {
		rts = Proposed(p.Choices)
	}
	p.Storage = DetectStorage(facts, rts)
	printDetection(out, p.Choices, p.Storage)

	if o.runtimesGiven {
		var cant []string
		for _, r := range o.Runtimes {
			if why := leftOut(p.Choices, r); why != "" && !mac { // a Mac's are refused before this (macRefusals)
				cant = append(cant, "--runtime "+r+": "+why)
			}
		}
		if len(cant) > 0 {
			return p, fmt.Errorf("this machine can't run what was asked for, so nothing was changed:\n  %s\nLeave --runtime out to get what it can run (%s)",
				strings.Join(cant, "\n  "), strings.Join(Proposed(p.Choices), ", "))
		}
	} else {
		o.Runtimes = rts
		if interactive && !mac {
			var opts []huh.Option[string]
			for _, c := range p.Choices {
				if c.Out == "" {
					opts = append(opts, huh.NewOption(c.Name+"  ("+c.Why+")", c.Name).Selected(c.Proposed))
				}
			}
			chosen := slices.Clone(rts)
			q := huh.NewMultiSelect[string]().Title("Which runtimes does " + o.Name + " run?").
				Description("Space selects, Enter confirms. The same as --runtime NAME for each.").Options(opts...).Value(&chosen)
			if err := huh.NewForm(huh.NewGroup(q)).WithInput(tty).WithOutput(out).Run(); err != nil {
				return p, err
			}
			o.Runtimes, p.Asked = chosen, true
		}
		o.runtimesGiven = true
	}
	o.InitOptions.Runtimes = o.Runtimes

	p.Storage = DetectStorage(facts, o.Runtimes)
	if !storageGiven && !mac && p.Storage.Needed && !p.Storage.VolumeGroup {
		device, loop := p.Storage.Device, p.Storage.LoopSize
		if loop == "" {
			loop = loopSizeFor(atoiOr(facts["disk_free_gib"], 0))
		}
		if interactive {
			const file = "file"
			var opts []huh.Option[string]
			for _, d := range p.Storage.Disks {
				opts = append(opts, huh.NewOption(d.Device+"  (an empty disk, "+d.Size+": --storage-device "+d.Device+")", d.Device))
			}
			opts = append(opts, huh.NewOption("a "+loop+" file at "+LoopPath+"  (--loop-storage "+loop+")", file))
			pick := device
			if pick == "" {
				pick = file
			}
			q := huh.NewSelect[string]().Title("Where do " + o.Name + "'s silo disks go?").
				Description("A whole disk is taken for Kevaso's volume group; it must be empty.").Options(opts...).Value(&pick)
			if err := huh.NewForm(huh.NewGroup(q)).WithInput(tty).WithOutput(out).Run(); err != nil {
				return p, err
			}
			p.Asked = true
			if pick == file {
				device = ""
			} else {
				device = pick
			}
		}
		if !interactive && device != "" {
			// A whole disk is taken only when a person says so: the flag, or the wizard's answer.
			_, _ = fmt.Fprintf(out, "→ an empty disk was found (%s) and is left alone: silo disks go in a %s file at %s. To use the disk instead: --storage-device %s\n",
				device, loop, LoopPath, device)
			device = ""
		}
		if device != "" {
			o.StorageDevice = device
		} else {
			o.LoopStorage = loop
		}
	}
	if !storageGiven && !mac && p.Storage.Needed && p.Storage.VolumeGroup && p.Storage.LoopFile != "" {
		// The volume group is in Kevaso's own file (a worker installed before, run again): the unit
		// keeps naming the file, or after a reboot nothing attaches it and the pool is gone.
		o.LoopStorage = p.Storage.LoopFile
	}
	if askName && interactive && !o.nameGiven {
		name := o.Name
		q := huh.NewInput().Title("What is this host called in the cluster?").
			Description("The same as --host NAME=ADDRESS.").Value(&name).
			Validate(func(s string) error {
				if s == "" || strings.ContainsAny(s, " @:/=,") {
					return errors.New("one word")
				}
				return nil
			})
		if err := huh.NewForm(huh.NewGroup(q)).WithInput(tty).WithOutput(out).Run(); err != nil {
			return p, err
		}
		o.Name, o.nameGiven, p.Asked = name, true, true
	}
	return p, nil
}

// WorkerCommand is the full kvoadm worker install command for o: what to type to get the same
// worker with no question asked. Pure.
func WorkerCommand(o HostAddOptions) string {
	target := o.Address
	if strings.Contains(target, ":") {
		target = "[" + target + "]"
	}
	if o.User != "" && o.User != "root" {
		target = o.User + "@" + target
	}
	if o.SSHPort != 0 && o.SSHPort != 22 {
		target += ":" + strconv.Itoa(o.SSHPort)
	}
	args := []string{"kvoadm", "worker", "install", "--host", o.Name + "=" + target, "--kevasod", o.Kevasod}
	add := func(flag, v string) {
		if v != "" {
			args = append(args, flag, v)
		}
	}
	add("--host-key", o.HostKey)
	if o.internalGiven {
		add("--internal-ip", o.InternalIP)
	}
	if o.externalGiven {
		add("--external-ip", o.ExternalIP)
	}
	if len(o.Runtimes) == 0 {
		args = append(args, "--runtime", "none")
	}
	for _, r := range o.Runtimes {
		args = append(args, "--runtime", r)
	}
	add("--storage-device", o.StorageDevice)
	add("--loop-storage", o.LoopStorage)
	add("--region", o.Region)
	add("--zone", o.Zone)
	keys := make([]string, 0, len(o.Labels))
	for k := range o.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--label", k+"="+o.Labels[k])
	}
	if o.BehindNAT {
		args = append(args, "--behind-nat")
	}
	if o.Firewall != "" {
		args = append(args, "--firewall="+o.Firewall)
	}
	add("--server", o.ServerForIt)
	add("--egress-extra-ca", o.EgressExtraCA)
	add("--openshell-gateway-scope", o.GatewayScope)
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$&|;<>()*?") {
			args[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return strings.Join(args, " ")
}
