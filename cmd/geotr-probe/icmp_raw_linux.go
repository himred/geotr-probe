package main

// Socket ICMP brut : secours quand les ping sockets sont refuses par la machine.
// Il recoit tous les ICMP de la machine ; on ne garde que ceux qui portent notre
// identifiant d'echo, dans la reponse de la cible ou dans la copie de notre paquet
// que contient chaque erreur ICMP (Time Exceeded, Destination Unreachable).

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const capNetRaw = 13

var (
	idMu   sync.Mutex
	idUsed = map[uint16]bool{}
)

// rawID : identifiant d'echo propre a une trace, different des traces en cours.
func rawID() uint16 {
	idMu.Lock()
	defer idMu.Unlock()
	for {
		id := uint16(rand.N(65535) + 1)
		if !idUsed[id] {
			idUsed[id] = true
			return id
		}
	}
}

func releaseID(id uint16) {
	idMu.Lock()
	delete(idUsed, id)
	idMu.Unlock()
}

// withNetRaw execute f avec CAP_NET_RAW active. Le binaire l'a en "permise" (setcap
// cap_net_raw=+p) mais pas en "active" : ainsi il demarre meme si Docker la retire
// (--cap-drop ALL), et ne l'active que le temps d'ouvrir le socket. Les capacites
// sont propres a chaque thread : f tourne sur un thread verrouille, puis on rebaisse.
func withNetRaw(f func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	type hdr struct {
		version uint32
		pid     int32
	}
	type data struct{ effective, permitted, inheritable uint32 }
	h := hdr{version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
	var d [2]data
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0])), 0); e != 0 {
		f()
		return
	}
	old := d[0].effective
	if d[0].permitted&(1<<capNetRaw) != 0 && old&(1<<capNetRaw) == 0 {
		d[0].effective |= 1 << capNetRaw
		syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0])), 0)
		defer func() {
			d[0].effective = old
			syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d[0])), 0)
		}()
	}
	f()
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func (s *icmpSock) readRaw(sent map[uint16]sentProbe, out func(reply)) {
	buf := make([]byte, 1500)
	for {
		n, from, err := syscall.Recvfrom(s.fd, buf, syscall.MSG_DONTWAIT)
		if err != nil {
			return // EAGAIN : plus rien a lire
		}
		now := time.Now()
		var src netip.Addr
		switch a := from.(type) {
		case *syscall.SockaddrInet4:
			src = netip.AddrFrom4(a.Addr)
		case *syscall.SockaddrInet6:
			src = netip.AddrFrom16(a.Addr).Unmap()
		default:
			continue
		}
		b := buf[:n]
		var typ, code byte
		var inner []byte // en-tete ICMP de notre paquet d'origine, ou de la reponse
		echoReply := false
		if s.v6 {
			// IPv6 brut : le paquet commence a l'en-tete ICMPv6
			if len(b) < 8 {
				continue
			}
			typ, code = b[0], b[1]
			switch typ {
			case 129:
				inner, echoReply = b, true
			case 1, 3: // Destination Unreachable, Time Exceeded
				// 8 octets d'en-tete d'erreur, puis l'en-tete IPv6 d'origine (40)
				if len(b) < 8+40+8 || b[8+6] != syscall.IPPROTO_ICMPV6 || b[48] != 128 {
					continue
				}
				inner = b[48:]
			default:
				continue
			}
		} else {
			// IPv4 brut : le paquet commence a l'en-tete IP
			if len(b) < 20 {
				continue
			}
			ihl := int(b[0]&0x0f) * 4
			if len(b) < ihl+8 {
				continue
			}
			icmp := b[ihl:]
			typ, code = icmp[0], icmp[1]
			switch typ {
			case 0:
				inner, echoReply = icmp, true
			case 3, 11:
				if len(icmp) < 8+20 {
					continue
				}
				o := icmp[8:]
				oihl := int(o[0]&0x0f) * 4
				if len(o) < oihl+8 || o[9] != syscall.IPPROTO_ICMP || o[oihl] != 8 {
					continue
				}
				inner = o[oihl:]
			default:
				continue
			}
		}
		if binary.BigEndian.Uint16(inner[4:6]) != s.id {
			continue // le ping ou la trace de quelqu'un d'autre
		}
		p, ok := sent[binary.BigEndian.Uint16(inner[6:8])]
		if !ok {
			continue
		}
		r := reply{ttl: p.ttl, ip: src, rtt: now.Sub(p.at), unreach: -1}
		if !echoReply && (!s.v6 && typ == 3 || s.v6 && typ == 1) {
			r.unreach = int(code)
		}
		out(r)
	}
}
