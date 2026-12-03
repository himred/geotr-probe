package main

// Traceroute d'une cible, rendu en evenements JSON (un par ligne) : start, un hop par
// (ttl, ip), puis end ou error. Le moteur est un traceroute ICMP sans privilege
// (icmp_linux.go). La cible est resolue ici, une fois, et l'agent annonce l'adresse
// qu'il a tracee, que le serveur ne pourrait pas deviner (DNS geographique).

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
)

type Event map[string]any

type TraceRequest struct {
	Job    string `json:"job"`
	Target string `json:"target"`
	Family int    `json:"family"` // 4, 6, ou 0 = IPv4 de preference
	Count  int    `json:"count"`  // paquets par rang, 1 a 3
}

var errRefused = errors.New("refused")

// Plages qu'un traceroute ne doit jamais viser : reseau du contributeur, adresses
// speciales. La sonde tourne chez quelqu'un, elle ne doit pas servir a sonder son LAN.
var forbidden = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
	"fc00::/7", "fe80::/10", "ff00::/8",
)

func mustPrefixes(s ...string) []netip.Prefix {
	var p []netip.Prefix
	for _, v := range s {
		p = append(p, netip.MustParsePrefix(v))
	}
	return p
}

func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range forbidden {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast()
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

// resolve rend l'adresse a tracer. Family 0 : IPv4 si la cible en a une, sinon IPv6.
func resolve(ctx context.Context, target string, family int) (netip.Addr, error) {
	if a, err := netip.ParseAddr(target); err == nil {
		a = a.Unmap()
		if family == 4 && !a.Is4() || family == 6 && !a.Is6() {
			return netip.Addr{}, fmt.Errorf("%s is not an IPv%d address", target, family)
		}
		return a, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot resolve %s", target)
	}
	for _, want := range []int{4, 6} {
		if family != 0 && family != want {
			continue
		}
		for _, a := range ips {
			a = a.Unmap()
			if a.Is4() == (want == 4) {
				return a, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no IPv%d address", target, family)
}

// pace : intervalle entre deux paquets (GEOTR_PACE_MS, 5 ms par defaut, 1 a 100).
var pace = func() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("GEOTR_PACE_MS")); err == nil && v >= 1 && v <= 100 {
		return time.Duration(v) * time.Millisecond
	}
	return 5 * time.Millisecond
}()

func ms(us int64) float64 { return math.Round(float64(us)) / 1000 }

// Trace emet start, puis un hop par (rang, ip) des sa premiere reponse, puis end ou error.
func Trace(ctx context.Context, req TraceRequest, emit func(Event)) {
	t0 := time.Now()
	fail := func(err error) { emit(Event{"type": "error", "job": req.Job, "message": err.Error()}) }

	if !validHost(req.Target) {
		fail(fmt.Errorf("%w: invalid target", errRefused))
		return
	}
	if req.Count < 1 || req.Count > 3 {
		req.Count = 1
	}
	ip, err := resolve(ctx, req.Target, req.Family)
	if err != nil {
		fail(err)
		return
	}
	if !publicAddr(ip) {
		fail(fmt.Errorf("%w: %s is not a public address", errRefused, ip))
		return
	}
	family := 4
	if ip.Is6() {
		family = 6
	}
	emit(Event{"type": "start", "job": req.Job, "agent": "geotr-probe", "version": Version,
		"method": "icmp", "target": req.Target, "target_ip": ip.String(), "family": family,
		"count": req.Count, "started": t0.UTC().Format(time.RFC3339Nano)})
	traceICMP(ctx, req, ip, t0, emit)
}

// traceICMP emet les hops dans l'ordre des ttl : un ttl part des que toutes ses
// reponses sont la (count), ou au delai. Le chemin s'arrete au premier ttl ou la
// cible repond, ou ou un routeur repond Destination Unreachable.
func traceICMP(ctx context.Context, req TraceRequest, ip netip.Addr, t0 time.Time, emit func(Event)) {
	type hop struct {
		ips     []netip.Addr
		rtt     map[netip.Addr]time.Duration
		n       int
		unreach int
	}
	var hops [maxTTL + 1]hop
	for i := range hops {
		hops[i].unreach = -1
	}
	stop, next, lastAnswered := maxTTL+1, 1, 0
	var timeouts []int

	onReply := func(r reply) {
		if r.ttl < 1 || r.ttl > maxTTL {
			return
		}
		h := &hops[r.ttl]
		if h.rtt == nil {
			h.rtt = map[netip.Addr]time.Duration{}
		}
		if old, ok := h.rtt[r.ip]; !ok {
			h.ips = append(h.ips, r.ip)
			h.rtt[r.ip] = r.rtt
		} else if r.rtt < old {
			h.rtt[r.ip] = r.rtt
		}
		h.n++
		if r.unreach >= 0 {
			h.unreach = r.unreach
		}
		if (r.ip == ip || r.unreach >= 0) && r.ttl < stop {
			stop = r.ttl
		}
	}
	flush := func(final bool) bool {
		for next <= maxTTL && next <= stop {
			h := &hops[next]
			if h.n < req.Count && !final {
				break
			}
			if h.n == 0 {
				timeouts = append(timeouts, next)
			} else {
				lastAnswered = next
				for _, a := range h.ips {
					e := Event{"type": "hop", "job": req.Job, "ttl": next, "ip": a.String(), "rtt_ms": ms(h.rtt[a].Microseconds())}
					if h.unreach >= 0 {
						e["icmp_unreach"] = h.unreach
					}
					emit(e)
				}
			}
			next++
		}
		return next > stop || next > maxTTL
	}

	// stop est le premier ttl ou le chemin s'arrete : on n'envoie que jusqu'a lui
	limit := func() int { return stop + 1 }
	nsent, err := icmpTrace(ctx, ip, req.Count, pace, onReply, limit, func(time.Time) bool { return flush(false) })
	if err != nil {
		emit(Event{"type": "error", "job": req.Job, "message": err.Error()})
		return
	}
	flush(true)
	// les ttl muets apres le dernier qui a repondu ne sont pas des trous du chemin
	kept := []int{}
	for _, t := range timeouts {
		if t < lastAnswered {
			kept = append(kept, t)
		}
	}
	emit(Event{"type": "end", "job": req.Job, "ttl_max": lastAnswered, "reached": stop <= maxTTL && hops[stop].unreach < 0 && hops[stop].rtt != nil && hasAddr(hops[stop].ips, ip),
		"duration_ms": time.Since(t0).Milliseconds(), "timeouts": kept, "sent": nsent})
}

func hasAddr(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}
