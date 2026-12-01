package integration

import (
	"strings"
	"testing"
)

// A lost laptop's admin folder stops working once the admin certificate is replaced (kvoadm init
// --from, kvoadm users resign --revoke-older): the real commands, over TLS, against a cluster
// whose admin socket signed the replacement. The new folder works.
func TestAReplacedAdminCertificateNoLongerRunsKvoadm(t *testing.T) {
	c := newCluster(t)
	key, csr, _ := clientKeyCSR(t)
	cert, ca, err := c.admin.SignUserCSR(c.ctx, "david", csr)
	if err != nil {
		t.Fatal(err)
	}
	adminCluster(t, "lost", c.url, ca, cert, key)
	if out, errs, code := run(c.ctx, kvoadmCmd, "", "host", "list"); code != 0 {
		t.Fatalf("the old folder before the replacement: exit %d\n%s%s", code, out, errs)
	}

	key2, csr2, _ := clientKeyCSR(t)
	cert2, ca2, err := c.admin.ReplaceUserCSR(c.ctx, "david", "", csr2)
	if err != nil {
		t.Fatal(err)
	}
	_, errs, code := run(c.ctx, kvoadmCmd, "", "host", "list")
	if code == 0 || !strings.Contains(errs, "UserCertReplaced") || !strings.Contains(errs, "no longer accepted") {
		t.Fatalf("the old folder after the replacement: exit %d\n%s", code, errs)
	}

	adminCluster(t, "rebuilt", c.url, ca2, cert2, key2)
	if out, errs, code := run(c.ctx, kvoadmCmd, "", "host", "list"); code != 0 {
		t.Fatalf("the rebuilt folder: exit %d\n%s%s", code, out, errs)
	}
}
