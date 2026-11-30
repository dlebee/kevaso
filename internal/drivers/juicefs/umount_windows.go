package juicefs

import "errors"

// unmount2: the JuiceFS driver runs on Linux workers only.
func unmount2(string) error { return errors.New("the JuiceFS driver runs on Linux workers only") }
