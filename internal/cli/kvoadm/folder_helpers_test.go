package kvoadm

// parseInit is kvoadm system install's flags with the login checked, the machine given first:
// the form the unit tests of the machine's flags were written in.
func parseInit(args []string) (InitOptions, error) {
	if len(args) == 0 {
		return parseSystemInstall(nil)
	}
	o, err := parseSystemInstall(append([]string{"--host", args[0]}, args[1:]...))
	if err != nil {
		return o, err
	}
	return o, needCredential(o)
}
