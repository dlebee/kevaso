//go:build darwin

package gate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// On a Mac the gate's connections arrive by a pf rdr (the guests' bridge to 127.0.0.1): their
// original destination is pf's, asked with DIOCNATLOOK on /dev/pf (xnu's struct pfioc_natlook,
// with Apple's port unions).

// natlook is xnu's struct pfioc_natlook (bsd/net/pfvar.h): four pf_addr (16 bytes), four
// pf_state_xport (a 4-byte union: the port in its first two bytes), then af, proto,
// proto_variant and direction. 84 bytes.
type natlook struct {
	saddr, daddr, rsaddr, rdaddr     [16]byte
	sxport, dxport, rsxport, rdxport [4]byte
	af, proto, protoVariant, dir     uint8
}

// diocNatlook is _IOWR('D', 23, struct pfioc_natlook).
const diocNatlook = 0xC0000000 | (uintptr(unsafe.Sizeof(natlook{}))&0x1fff)<<16 | 'D'<<8 | 23

const pfOut = 2 // PF_OUT: the state's direction as seen from the rdr'd connection's reply

var (
	pfOnce sync.Once
	pfDev  *os.File
	pfErr  error
)

// OriginalDst is where the client sent connection c before pf redirected it to the gate.
func OriginalDst(c net.Conn) (netip.AddrPort, error) {
	remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	pfOnce.Do(func() { pfDev, pfErr = os.OpenFile("/dev/pf", os.O_RDWR, 0) })
	if pfErr != nil {
		return netip.AddrPort{}, fmt.Errorf("/dev/pf: %w", pfErr)
	}
	r, l := remote.Addr().Unmap(), local.Addr().Unmap()
	if !r.Is4() || !l.Is4() {
		return netip.AddrPort{}, errors.New("the gate on a Mac takes IPv4 only")
	}
	nl := natlook{af: unix.AF_INET, proto: unix.IPPROTO_TCP, dir: pfOut}
	a4, b4 := r.As4(), l.As4()
	copy(nl.saddr[:], a4[:])
	copy(nl.daddr[:], b4[:])
	binary.BigEndian.PutUint16(nl.sxport[:], remote.Port())
	binary.BigEndian.PutUint16(nl.dxport[:], local.Port())
	//nolint:staticcheck // DIOCNATLOOK (xnu pf) has no libSystem wrapper, and x/sys none for its struct
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, pfDev.Fd(), diocNatlook, uintptr(unsafe.Pointer(&nl))); e != 0 {
		return netip.AddrPort{}, fmt.Errorf("DIOCNATLOOK: %w", e)
	}
	var d [4]byte
	copy(d[:], nl.rdaddr[:4])
	return netip.AddrPortFrom(netip.AddrFrom4(d), binary.BigEndian.Uint16(nl.rdxport[:])), nil
}
