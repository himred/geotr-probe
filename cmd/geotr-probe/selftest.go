package main

// Test de demarrage : un traceroute vers le hub, avant toute connexion. Si le hub
// repond des le premier rang, le reseau de la machine ne respecte pas le TTL des
// paquets (pile reseau en espace utilisateur : Docker Desktop sous Windows ou macOS,
// Docker ou Podman rootless, VPN ou proxy en mode TUN). Tout traceroute partirait
// alors droit sur la cible sans montrer un seul routeur : la sonde ne servirait a
// rien, elle ne se connecte donc pas.
//
// Un hub qui repond au premier rang en moins de 1 ms est en revanche sur la machine
// ou son reseau local (sonde de test lancee a cote du hub) : pas de refus.

import (
	"context"
	"net/url"
	"time"
)

// ttlCheck rend "OK", "FAIL" ou "skipped (...)", et pour FAIL l'adresse et le temps
// de reponse du hub. Test impossible (resolution, ICMP filtre, adresse privee) :
// skipped, la sonde demarre comme avant.
func ttlCheck(ctx context.Context, hub string) (string, string, float64) {
	u, err := url.Parse(hub)
	if err != nil || u.Hostname() == "" {
		return "skipped (bad hub URL)", "", 0
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var ip, failure string
	var rtt float64
	var reached bool
	ttlMax := 0
	Trace(ctx, TraceRequest{Job: "selftest", Target: u.Hostname(), Count: 2}, func(e Event) {
		switch e["type"] {
		case "start":
			ip, _ = e["target_ip"].(string)
		case "hop":
			if t, _ := e["ttl"].(int); t == 1 && e["ip"] == ip {
				rtt, _ = e["rtt_ms"].(float64)
			}
		case "end":
			reached, _ = e["reached"].(bool)
			ttlMax, _ = e["ttl_max"].(int)
		case "error":
			failure, _ = e["message"].(string)
		}
	})
	switch {
	case failure != "":
		return "skipped (" + failure + ")", "", 0
	case ttlMax == 0:
		return "skipped (no answer)", "", 0
	case reached && ttlMax == 1 && rtt >= 1:
		return "FAIL", ip, rtt
	}
	return "OK", "", 0
}
