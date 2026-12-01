// Package provider is what a provider's binaries are built on. kevasod runs each side of a
// Provider as a systemd unit:
//
//	BINARY node       --socket /run/kevaso-providers/NAME/node.sock       --config FILE
//	BINARY controller --socket /run/kevaso-providers/NAME/controller.sock --config FILE
//
// FILE is the Provider's spec.config as JSON (an object of strings). The controller side also gets
// the Provider's secret (spec.secretRef), one systemd credential per key: Credential reads one.
// Main parses that command line and serves the side; Side builds a side from any value, serving
// each interface it implements.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// The two sides, as the first argument names them.
const (
	NodeSide       = "node"
	ControllerSide = "controller"
)

// Side is a side serving every interface impl implements: khi.Hosts, klbi.LoadBalancers,
// kai.Addresses, kai.Announcer (the node side's), ksi.Controller, ksi.Node, kdi.DNS.
func Side(name, version string, impl any) *driver.Side {
	s := &driver.Side{Name: name, Version: version}
	if x, ok := impl.(khi.Hosts); ok {
		s.Services = append(s.Services, khi.Service(x))
	}
	if x, ok := impl.(klbi.LoadBalancers); ok {
		s.Services = append(s.Services, klbi.Service(x))
	}
	if x, ok := impl.(kai.Addresses); ok {
		s.Services = append(s.Services, kai.AddressesService(x))
	}
	if x, ok := impl.(kai.Announcer); ok {
		s.Services = append(s.Services, kai.AnnouncerService(x))
	}
	if x, ok := impl.(ksi.Controller); ok {
		s.Services = append(s.Services, ksi.ControllerService(x))
	}
	if x, ok := impl.(ksi.Node); ok {
		s.Services = append(s.Services, ksi.NodeService(x))
	}
	if x, ok := impl.(kdi.DNS); ok {
		s.Services = append(s.Services, kdi.Service(x))
	}
	return s
}

// Config is the Provider's spec.config.
type Config map[string]string

// ReadConfig reads the config file kevasod wrote ("": none).
func ReadConfig(path string) (Config, error) {
	if path == "" {
		return Config{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if c == nil {
		c = Config{}
	}
	return c, nil
}

// ErrNoCredential is a key the Provider's secret doesn't have (or a side without the secret: the
// node side never has it).
var ErrNoCredential = errors.New("no such credential")

// Credential is one key of the Provider's secret, as systemd hands it to the controller side
// ($CREDENTIALS_DIRECTORY/KEY), trailing newlines trimmed.
func Credential(key string) ([]byte, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" || key == "" || strings.ContainsAny(key, "/\x00") || key == "." || key == ".." {
		return nil, fmt.Errorf("credential %q: %w", key, ErrNoCredential)
	}
	b, err := os.ReadFile(filepath.Join(dir, key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("credential %q: %w", key, ErrNoCredential)
	}
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

// Sides makes a provider's sides from its config: nil for a side the binary doesn't have.
type Sides struct {
	Node       func(ctx context.Context, c Config) (any, error)
	Controller func(ctx context.Context, c Config) (any, error)
}

// Main is a provider binary's main: it parses `node|controller --socket PATH --config FILE`, makes
// that side and serves it until SIGTERM.
func Main(name, version string, sides Sides) {
	if err := Run(context.Background(), name, version, sides, os.Args[1:]); err != nil {
		log.Printf("%s: %v", name, err)
		os.Exit(1)
	}
}

// Run is Main with its arguments (tests).
func Run(ctx context.Context, name, version string, sides Sides, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s node|controller --socket PATH [--config FILE]", name)
	}
	which := args[0]
	var make func(context.Context, Config) (any, error)
	switch which {
	case NodeSide:
		make = sides.Node
	case ControllerSide:
		make = sides.Controller
	default:
		return fmt.Errorf("usage: %s node|controller --socket PATH [--config FILE]: no side %q", name, which)
	}
	if make == nil {
		return fmt.Errorf("%s has no %s side", name, which)
	}
	fs := flag.NewFlagSet(which, flag.ContinueOnError)
	socket := fs.String("socket", "", "where kevasod finds this side")
	cfgFile := fs.String("config", "", "the Provider's spec.config (JSON)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *socket == "" {
		*socket = filepath.Join(driver.Dir, name, which+".sock")
	}
	cfg, err := ReadConfig(*cfgFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	impl, err := make(ctx, cfg)
	if err != nil {
		return err
	}
	side := Side(name, version, impl)
	if len(side.Services) == 0 {
		return fmt.Errorf("its %s side serves no interface", which)
	}
	side.OnRegistration = func(accepted bool, why string, versions map[string]string) {
		if accepted {
			log.Printf("%s %s side registered: %v", name, which, versions)
		} else {
			log.Printf("%s %s side refused: %s", name, which, why)
		}
	}
	log.Printf("%s %s %s side on %s", name, version, which, *socket)
	return driver.Serve(ctx, *socket, side)
}
