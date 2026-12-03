package main

// Traceroute ICMP sans privilege. Un socket SOCK_DGRAM/IPPROTO_ICMP (ping socket) est
// permis a tout groupe de net.ipv4.ping_group_range, ouvert par defaut dans Docker :
// ni root ni CAP_NET_RAW. Le noyau y fixe l'identifiant et la somme de controle de
// l'echo. Avec IP_RECVERR, les ICMP d'erreur que provoquent nos paquets (Time
// Exceeded d'un routeur, Destination Unreachable) arrivent dans la file d'erreurs du
// socket, avec l'adresse du routeur et l'en-tete de notre paquet, donc son numero.
// L'echo reply de la cible arrive, lui, en lecture normale.
//
// Les ttl partent l'un apres l'autre, espaces de pace (5 ms par defaut) : la box et
// la cible voient un flux regulier et non une rafale, et l'envoi s'arrete des que la
// cible (ou un Destination Unreachable) a repondu, ce qui evite de bombarder une
// cible proche de pings inutiles. Chaque routeur ne recoit qu'un paquet par tour.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	maxTTL          = 30
	hopTimeout      = 2 * time.Second
	soEeOriginICMP  = 2
	soEeOriginICMP6 = 3
)

var payload = []byte("geotraceroute.com traceroute probe..") // 36 octets

type reply struct {
	ttl     int
	ip      netip.Addr
	rtt     time.Duration
	unreach int // code ICMP Destination Unreachable, -1 sinon
}

type icmpSock struct {
	fd  int
	v6  bool
	raw bool   // socket brut (secours) : en-tete ICMP et filtrage faits ici
	id  uint16 // identifiant d'echo du socket brut
	dst syscall.Sockaddr
}

// openICMP ouvre d'abord un socket ICMP non privilegie (ping socket). Si la machine
// le refuse (net.ipv4.ping_group_range ferme, frequent en --network host), il passe
// a un socket brut : CAP_NET_RAW est accordee par defaut par Docker, et posee sur le
// binaire (setcap cap_net_raw=+p, cf. docker/Dockerfile), ce qui evite de tourner en
// root. Le contributeur n'a rien a regler.
func openICMP(dst netip.Addr) (*icmpSock, error) {
	s := &icmpSock{v6: dst.Is6()}
	if s.v6 {
		s.dst = &syscall.SockaddrInet6{Addr: dst.As16()}
	} else {
		s.dst = &syscall.SockaddrInet4{Addr: dst.As4()}
	}
	// GEOTR_ICMP=raw force le socket brut (diagnostic, comparaison des deux modes)
	var err error = syscall.EPERM
	if os.Getenv("GEOTR_ICMP") != "raw" {
		err = s.openDgram()
	}
	if err == nil {
		return s, nil
	}
	if rerr := s.openRaw(); rerr == nil {
		return s, nil
	} else {
		return nil, fmt.Errorf("no ICMP socket: unprivileged: %v, raw: %v", err, rerr)
	}
}

func (s *icmpSock) openDgram() error {
	var err error
	if s.v6 {
		s.fd, err = syscall.Socket(syscall.AF_INET6, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
		if err == nil {
			err = syscall.SetsockoptInt(s.fd, syscall.SOL_IPV6, syscall.IPV6_RECVERR, 1)
		}
	} else {
		s.fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
		if err == nil {
			err = syscall.SetsockoptInt(s.fd, syscall.SOL_IP, syscall.IP_RECVERR, 1)
		}
	}
	if err != nil && s.fd > 0 {
		syscall.Close(s.fd)
	}
	return err
}

func (s *icmpSock) openRaw() error {
	var err error
	withNetRaw(func() {
		if s.v6 {
			s.fd, err = syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMPV6)
		} else {
			s.fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
		}
	})
	if err != nil {
		return err
	}
	s.raw = true
	s.id = rawID()
	return nil
}

func (s *icmpSock) send(ttl int, seq uint16) error {
	var err error
	if s.v6 {
		err = syscall.SetsockoptInt(s.fd, syscall.SOL_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
	} else {
		err = syscall.SetsockoptInt(s.fd, syscall.SOL_IP, syscall.IP_TTL, ttl)
	}
	if err != nil {
		return err
	}
	// 64 octets avec l'en-tete IPv4 (taille par defaut de mtr) : certains routeurs,
	// ceux de NTT par exemple, ne repondent pas aux paquets de 28 ou 36 octets.
	// Les donnees disent d'ou vient ce trafic a l'operateur qui le verrait.
	pkt := make([]byte, 8+len(payload))
	copy(pkt[8:], payload)
	pkt[0] = 8
	if s.v6 {
		pkt[0] = 128
	}
	binary.BigEndian.PutUint16(pkt[6:], seq)
	if s.raw {
		// socket brut : l'identifiant et, en IPv4, la somme de controle sont a nous
		// (en IPv6 le noyau calcule toujours la somme d'un socket ICMPv6)
		binary.BigEndian.PutUint16(pkt[4:], s.id)
		if !s.v6 {
			binary.BigEndian.PutUint16(pkt[2:], checksum(pkt))
		}
		return syscall.Sendto(s.fd, pkt, 0, s.dst)
	}
	// Avec IP_RECVERR, l'erreur ICMP d'un paquet precedent (Time Exceeded...) peut
	// ressortir sur l'envoi suivant : elle est deja dans la file d'erreurs, et le
	// paquet n'est pas parti. On renvoie.
	for try := 0; ; try++ {
		err = syscall.Sendto(s.fd, pkt, 0, s.dst)
		switch err {
		case syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN, syscall.ECONNREFUSED, syscall.EPROTO, syscall.EMSGSIZE:
			if try < 5 {
				continue
			}
		}
		return err
	}
}

// wait attend des donnees ou une erreur sur le socket, au plus d. ppoll existe sur
// toutes les architectures Linux (poll n'existe pas sur arm64).
func (s *icmpSock) wait(d time.Duration) {
	if d <= 0 {
		return
	}
	pfd := struct {
		fd      int32
		events  int16
		revents int16
	}{int32(s.fd), 0x1 /* POLLIN */, 0}
	ts := syscall.NsecToTimespec(d.Nanoseconds())
	syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
}

// read rend les reponses disponibles sans bloquer : file d'erreurs, puis echo replies.
func (s *icmpSock) read(sent map[uint16]sentProbe, out func(reply)) {
	if s.raw {
		s.readRaw(sent, out)
		return
	}
	buf := make([]byte, 1500)
	oob := make([]byte, 512)
	for {
		n, oobn, _, _, err := syscall.Recvmsg(s.fd, buf, oob, syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
		if err != nil {
			break
		}
		now := time.Now()
		if n < 8 {
			continue
		}
		p, ok := sent[binary.BigEndian.Uint16(buf[6:8])]
		if !ok {
			continue
		}
		msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
		for _, m := range msgs {
			if !(m.Header.Level == syscall.SOL_IP && m.Header.Type == syscall.IP_RECVERR ||
				m.Header.Level == syscall.SOL_IPV6 && m.Header.Type == syscall.IPV6_RECVERR) || len(m.Data) < 16 {
				continue
			}
			origin, typ, code := m.Data[4], m.Data[5], m.Data[6]
			if origin != soEeOriginICMP && origin != soEeOriginICMP6 {
				continue
			}
			ip, ok := offender(m.Data[16:])
			if !ok {
				continue
			}
			r := reply{ttl: p.ttl, ip: ip, rtt: now.Sub(p.at), unreach: -1}
			// Destination Unreachable : type 3 en IPv4, 1 en IPv6. Time Exceeded : 11 / 3.
			if origin == soEeOriginICMP && typ == 3 || origin == soEeOriginICMP6 && typ == 1 {
				r.unreach = int(code)
			}
			out(r)
		}
	}
	for {
		n, _, err := syscall.Recvfrom(s.fd, buf, syscall.MSG_DONTWAIT)
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return
		}
		if err != nil {
			continue // erreur en attente (deja lue par la file d'erreurs)
		}
		now := time.Now()
		// echo reply : type 0 (IPv4) ou 129 (IPv6), numero en 6:8
		if n < 8 || !(buf[0] == 0 || buf[0] == 129) {
			continue
		}
		if p, ok := sent[binary.BigEndian.Uint16(buf[6:8])]; ok {
			a, _ := netip.AddrFromSlice(sockaddrIP(s.dst))
			out(reply{ttl: p.ttl, ip: a.Unmap(), rtt: now.Sub(p.at), unreach: -1})
		}
	}
}

func sockaddrIP(sa syscall.Sockaddr) []byte {
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return a.Addr[:]
	case *syscall.SockaddrInet6:
		return a.Addr[:]
	}
	return nil
}

// offender lit l'adresse du routeur, une sockaddr placee apres sock_extended_err.
func offender(b []byte) (netip.Addr, bool) {
	if len(b) < 8 {
		return netip.Addr{}, false
	}
	switch binary.LittleEndian.Uint16(b[0:2]) {
	case syscall.AF_INET:
		a, ok := netip.AddrFromSlice(b[4:8])
		return a, ok
	case syscall.AF_INET6:
		if len(b) < 24 {
			return netip.Addr{}, false
		}
		a, ok := netip.AddrFromSlice(b[8:24])
		return a.Unmap(), ok
	}
	return netip.Addr{}, false
}

type sentProbe struct {
	ttl int
	at  time.Time
}

// icmpTrace envoie count tours de paquets, un par ttl jusqu'a limit() (premier ttl
// ou le chemin s'arrete, maxTTL+1 tant qu'on ne le connait pas), espaces de pace.
// Il appelle onReply pour chaque reponse, jusqu'a ce que done() dise que le chemin
// est complet, ou au delai apres le dernier envoi.
func icmpTrace(ctx context.Context, dst netip.Addr, count int, pace time.Duration, onReply func(reply), limit func() int, done func(now time.Time) bool) (int, error) {
	s, err := openICMP(dst)
	if err != nil {
		return 0, err
	}
	defer func() {
		syscall.Close(s.fd)
		if s.raw {
			releaseID(s.id)
		}
	}()

	sent := map[uint16]sentProbe{}
	seq := uint16(time.Now().UnixNano()) // depart aleatoire : un autre traceroute ne se melange pas
	// listen lit les reponses jusqu'a l'instant end
	listen := func(end time.Time) {
		for {
			s.read(sent, onReply)
			if !time.Now().Before(end) || ctx.Err() != nil {
				return
			}
			s.wait(time.Until(end))
		}
	}
	var last time.Time
	for round := 0; round < count; round++ {
		for ttl := 1; ttl <= maxTTL && ttl < limit(); ttl++ {
			if ctx.Err() != nil {
				return len(sent), ctx.Err()
			}
			seq++
			last = time.Now()
			sent[seq] = sentProbe{ttl, last}
			if err := s.send(ttl, seq); err != nil {
				return len(sent), fmt.Errorf("send: %v", err)
			}
			listen(last.Add(pace))
		}
	}
	deadline := last.Add(hopTimeout)
	for {
		s.read(sent, onReply)
		now := time.Now()
		if done(now) || now.After(deadline) || ctx.Err() != nil {
			return len(sent), nil
		}
		s.wait(min(deadline.Sub(now), 50*time.Millisecond))
	}
}
