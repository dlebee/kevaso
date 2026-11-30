package kvoadm

// parseInit is kvoadm system install's flags for one machine with the login checked, the
// machine given first: the form the unit tests of the machine's flags were written in.
func parseInit(args []string) (InitOptions, error) {
	if len(args) == 0 {
		_, err := parseSystem(nil, true)
		return InitOptions{}, err
	}
	hosts, err := parseSystem(append([]string{"--host", args[0]}, args[1:]...), true)
	if err != nil {
		return InitOptions{}, err
	}
	return hosts[0].InitOptions, needCredential(hosts[0].InitOptions)
}
