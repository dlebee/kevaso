package agent

import "testing"

func TestInMountTable(t *testing.T) {
	table := []byte(`22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
98 22 0:52 /volumes/u/home /var/lib/kevaso/volumes/u/home rw,nosuid,nodev,relatime shared:50 - fuse.juicefs JuiceFS:kevaso rw
99 22 0:53 / /mnt/with\040space rw - tmpfs tmpfs rw
`)
	for dir, want := range map[string]bool{
		"/var/lib/kevaso/volumes/u/home":  true,
		"/var/lib/kevaso/volumes/u/home/": true,
		"/var/lib/kevaso/volumes/u/hom":   false,
		"/var/lib/kevaso/volumes/u":       false,
		"/mnt/with space":                 true,
		"/mnt/with\\040space":             false,
	} {
		if got := inMountTable(table, dir); got != want {
			t.Errorf("%q: %v, want %v", dir, got, want)
		}
	}
}
