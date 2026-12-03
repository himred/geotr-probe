package main

// Mode demon : l'agent n'ouvre aucun port. Chaque worker demande une tache au hub
// (GET /v1/poll, garde ouvert jusqu'a 25 s par le hub, relance aussitot), verifie sa
// signature, lance la trace et renvoie le flux JSON au fil de l'eau
// (POST /v1/result/<id>, corps envoye par morceaux). Ces requetes repetees servent
// aussi de signal de vie au hub.

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/himred/geotr-probe/proto"
)

// Cle publique du hub (base64), fixee a la compilation : -ldflags "-X main.hubPubKey=...".
var hubPubKey = ""

const defaultHub = "https://probes.geotraceroute.com"

type daemon struct {
	hub     string
	key     string
	keyID   string
	pub     ed25519.PublicKey
	workers int
	client  *http.Client

	instance string // tire au demarrage : le hub refuse un second agent avec la meme cle

	fmu       sync.Mutex
	v4, v6    bool // familles qui marchent vraiment (testFamilies)
	lastHello time.Time

	mu   sync.Mutex
	seen map[string]time.Time // taches deja executees : une tache rejouee est refusee
}

func readKey() (string, error) {
	if f := os.Getenv("GEOTR_KEY_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if k := strings.TrimSpace(os.Getenv("GEOTR_KEY")); k != "" {
		return k, nil
	}
	return "", errors.New("GEOTR_KEY is not set (the key given when you registered the probe)")
}

// testFamilies verifie que l'IPv4 et l'IPv6 marchent vraiment : une route ne suffit
// pas (beaucoup de connexions de particuliers ont une route IPv6 mais pas d'IPv6 qui
// passe). Le test est un appel au hub force dans chaque famille ; le hub y apprend en
// meme temps l'adresse publique de la sonde dans cette famille.
func (d *daemon) testFamilies(ctx context.Context) {
	ok := map[string]bool{}
	for _, network := range []string{"tcp4", "tcp6"} {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		}}
		req, err := d.request(ctx, "GET", "/v1/hello?family="+network[3:], nil)
		if err != nil {
			continue
		}
		req.Header.Set("X-Probe-V4", "")
		req.Header.Set("X-Probe-V6", "")
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			ok[network] = resp.StatusCode == http.StatusNoContent
		}
	}
	d.fmu.Lock()
	d.lastHello = time.Now()
	changed := d.v4 != ok["tcp4"] || d.v6 != ok["tcp6"]
	d.v4, d.v6 = ok["tcp4"], ok["tcp6"]
	d.fmu.Unlock()
	if changed {
		log.Printf("connectivity: IPv4 %v, IPv6 %v", ok["tcp4"], ok["tcp6"])
	}
}

// reachable : appel rapide au hub (/v1/hello repond aussitot), sans changer les
// familles annoncees.
func (d *daemon) reachable(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := d.request(ctx, "GET", "/v1/hello", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Probe-V4", "")
	req.Header.Set("X-Probe-V6", "")
	resp, err := d.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

// retest refait le test des familles quand un worker retrouve le hub ; un seul test
// meme si plusieurs workers reviennent en meme temps.
func (d *daemon) retest(ctx context.Context) {
	d.fmu.Lock()
	if time.Since(d.lastHello) < 5*time.Second {
		d.fmu.Unlock()
		return
	}
	d.lastHello = time.Now()
	d.fmu.Unlock()
	go d.testFamilies(ctx)
}

// helloSoon relance le test des familles a la demande du hub, une fois par minute au plus.
func (d *daemon) helloSoon() {
	d.fmu.Lock()
	if time.Since(d.lastHello) < time.Minute {
		d.fmu.Unlock()
		return
	}
	d.lastHello = time.Now()
	d.fmu.Unlock()
	go d.testFamilies(context.Background())
}

func (d *daemon) families() (bool, bool) {
	d.fmu.Lock()
	defer d.fmu.Unlock()
	return d.v4, d.v6
}

func runDaemon(ctx context.Context) error {
	key, err := readKey()
	if err != nil {
		return err
	}
	if v := os.Getenv("GEOTR_HUB_PUBKEY"); v != "" {
		hubPubKey = v
	}
	pub, err := base64.StdEncoding.DecodeString(hubPubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("no valid hub public key built in")
	}
	d := &daemon{
		hub:     strings.TrimRight(envOr("GEOTR_HUB", defaultHub), "/"),
		key:     key,
		keyID:   proto.KeyID(key),
		pub:     pub,
		workers: envInt("GEOTR_WORKERS", 2, 1, 4),
		client: &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			// un DialContext propre desactive HTTP/2 par defaut : on le redemande, pour
			// que tous les workers partagent une seule connexion au hub
			ForceAttemptHTTP2:   true,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		}},
		seen:     map[string]time.Time{},
		instance: newInstance(),
	}
	if !strings.HasPrefix(d.hub, "https://") && os.Getenv("GEOTR_INSECURE") != "1" {
		return errors.New("GEOTR_HUB is not https (set GEOTR_INSECURE=1 for tests only)")
	}
	res, ip, rtt := ttlCheck(ctx, d.hub)
	log.Printf("Starting a traceroute check ... %s", res)
	if res == "FAIL" {
		log.Printf("Your network setup does not allow the probe to do traceroutes: the hub (%s) "+
			"answered at hop 1 (%.1f ms), the IP TTL of the packets is not honored", ip, rtt)
		log.Printf("Usual causes: Docker Desktop (Windows, macOS), rootless Docker or Podman, " +
			"a VPN or proxy in TUN mode. Run the probe with Docker Engine on Linux (--network host)")
		log.Printf("Probe not started")
		<-ctx.Done()
		return nil
	}
	d.testFamilies(ctx)
	v4, v6 := d.families()
	log.Printf("geotr-probe %s: key %s..., IPv4 %v, IPv6 %v, %d workers", Version, d.keyID[:8], v4, v6, d.workers)
	if !v4 && !v6 {
		log.Printf("hub unreachable for now, will keep trying")
	}
	go func() {
		for ctx.Err() == nil {
			sleep(ctx, 10*time.Minute)
			if ctx.Err() == nil { // pas de test pendant l'arret : il echouerait
				d.testFamilies(ctx)
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < d.workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			// depart decale : les workers (et les agents apres un redemarrage du hub)
			// n'arrivent pas tous dans la meme seconde
			sleep(ctx, time.Duration(n)*time.Second)
			d.worker(ctx, n)
		}(i)
	}
	wg.Wait()
	d.bye()
	return nil
}

// bye previent le hub que l'agent s'arrete : sa cle est liberee, et l'agent qui le
// remplace (conteneur redemarre) est accepte sans attendre.
func (d *daemon) bye() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := d.request(ctx, "POST", "/v1/bye", nil)
	if err != nil {
		return
	}
	// pas d'annonce de familles : l'agent s'en va, il ne dit rien de sa connectivite
	req.Header.Set("X-Probe-V4", "")
	req.Header.Set("X-Probe-V6", "")
	if resp, err := d.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

func (d *daemon) worker(ctx context.Context, n int) {
	backoff := time.Second
	failing := false
	for ctx.Err() == nil {
		env, err := d.poll(ctx)
		if errors.Is(err, errInUse) {
			// La meme cle tourne deja sur une autre machine : on attend qu'elle s'arrete.
			if n == 0 && !failing {
				log.Printf("key already used by another running probe: this one stays idle (retry every 15s)")
			}
			failing = true
			sleep(ctx, 15*time.Second)
			// appel rapide : si l'autre agent s'est arrete, celui-ci prend le relais tout
			// de suite, avec un test de connectivite (le premier avait ete refuse)
			if d.reachable(ctx) {
				if n == 0 {
					log.Printf("key free again: this probe is now active")
				}
				d.retest(ctx)
				failing = false
			}
			continue
		}
		var rej rejected
		if errors.As(err, &rej) {
			// Cle refusee (sonde desactivee, revoquee, cle inconnue) : inutile d'insister.
			// On redemande toutes les 10 minutes : une sonde reactivee revient seule.
			if n == 0 {
				log.Printf("key rejected by GeoTraceroute: %s (retry in 10m)", string(rej))
			}
			failing = true
			sleep(ctx, 10*time.Minute)
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Attente croissante plafonnee a 1 minute, avec du hasard : apres une
			// coupure du hub, les agents reviennent vite mais pas tous a la meme seconde.
			wait := backoff/2 + rand.N(backoff)
			// un seul worker journalise, sinon chaque echec apparait en double
			if n == 0 {
				log.Printf("hub unreachable: %v (retry in %s)", noURL(err), wait.Round(time.Second))
			}
			failing = true
			sleep(ctx, wait)
			backoff = min(backoff*2, time.Minute)
			// avant de reprendre l'attente de taches (jusqu'a 25 s), un appel rapide
			// dit si le hub est revenu : le retour est journalise tout de suite
			if d.reachable(ctx) {
				if n == 0 {
					log.Printf("hub reachable again")
				}
				d.retest(ctx)
				failing, backoff = false, time.Second
			}
			continue
		}
		if failing {
			if n == 0 {
				log.Printf("hub reachable again")
			}
			d.retest(ctx) // le test du demarrage a pu echouer (hub absent, cle deja prise)
		}
		failing = false
		backoff = time.Second
		if env == nil {
			continue // pas de tache pendant l'attente : on redemande
		}
		job, err := proto.Open(d.pub, *env, d.keyID, time.Now())
		if err == nil && !d.firstTime(job.ID) {
			err = errors.New("replayed job")
		}
		if err != nil {
			log.Printf("job refused: %v", err)
			d.refuse(ctx, *env, err)
			continue
		}
		d.run(ctx, job)
	}
}

func (d *daemon) firstTime(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for k, t := range d.seen {
		if now.Sub(t) > 5*time.Minute {
			delete(d.seen, k)
		}
	}
	if _, ok := d.seen[id]; ok {
		return false
	}
	d.seen[id] = now
	return true
}

func (d *daemon) request(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.hub+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+d.key)
	req.Header.Set("User-Agent", "geotr-probe/"+Version)
	req.Header.Set("X-Probe-Proto", strconv.Itoa(proto.Version))
	req.Header.Set("X-Probe-Instance", d.instance)
	v4, v6 := d.families()
	req.Header.Set("X-Probe-V4", boolStr(v4))
	req.Header.Set("X-Probe-V6", boolStr(v6))
	return req, nil
}

// poll rend une tache, nil si le hub n'en a pas eu pendant l'attente.
func (d *daemon) poll(ctx context.Context) (*proto.Envelope, error) {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, err := d.request(ctx, "GET", "/v1/poll", nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Hub-Hello") == "1" {
		d.helloSoon()
	}
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		var e proto.Envelope
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e); err != nil {
			return nil, err
		}
		return &e, nil
	case http.StatusConflict:
		return nil, errInUse
	case http.StatusUnauthorized, http.StatusForbidden:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, rejected(strings.TrimSpace(string(msg)))
	default:
		// Le message du hub est du texte court ; une page HTML (nginx en maintenance,
		// proxy) ne serait que du bruit dans le journal : on n'en garde que le statut.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		text := strings.TrimSpace(string(msg))
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || strings.Contains(text, "<") || len(text) > 200 {
			return nil, errors.New(resp.Status)
		}
		return nil, fmt.Errorf("%s: %s", resp.Status, text)
	}
}

// refuse previent le hub qu'une tache est rejetee, pour que la demande echoue tout
// de suite au lieu d'attendre son delai. Seul l'id est lu dans la tache non verifiee :
// il ne sert qu'a adresser ce message d'erreur, rien n'est execute.
func (d *daemon) refuse(ctx context.Context, env proto.Envelope, why error) {
	b, err := base64.StdEncoding.DecodeString(env.Payload)
	var j struct {
		ID string `json:"id"`
	}
	if err != nil || json.Unmarshal(b, &j) != nil || j.ID == "" || strings.Trim(j.ID, "0123456789abcdef") != "" || len(j.ID) > 64 {
		return
	}
	line, _ := json.Marshal(Event{"type": "error", "job": j.ID, "message": "job refused by the probe: " + why.Error()})
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := d.request(ctx, "POST", "/v1/result/"+j.ID, strings.NewReader(string(line)+"\n"))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if resp, err := d.client.Do(req); err == nil {
		resp.Body.Close()
	}
}

// run lance la trace et envoie chaque evenement des qu'il est produit.
func (d *daemon) run(ctx context.Context, job proto.Job) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	go func() {
		enc := json.NewEncoder(pw)
		Trace(ctx, TraceRequest{Job: job.ID, Target: job.Target, Family: job.Family, Count: job.Count},
			func(e Event) { enc.Encode(e) })
		pw.Close()
	}()
	req, err := d.request(ctx, "POST", "/v1/result/"+job.ID, pr)
	if err != nil {
		pr.CloseWithError(err)
		return
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := d.client.Do(req)
	if err != nil {
		pr.CloseWithError(err)
		log.Printf("job %s: result not delivered: %v", job.ID, noURL(err))
		return
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	// la cible n'est pas journalisee : elle appartient a l'utilisateur qui a lance la trace
	log.Printf("job %s", job.ID)
}

var errInUse = errors.New("key already used by another running probe")

func newInstance() string {
	b := make([]byte, 8)
	crand.Read(b)
	return hex.EncodeToString(b)
}

// rejected : le hub refuse la cle (401/403), avec sa raison.
type rejected string

func (r rejected) Error() string { return "key rejected: " + string(r) }

// noURL rend une cause d'erreur reseau sans l'adresse du hub : Go la glisse dans la
// requete (Get "https://..."), la resolution (lookup <nom>), la connexion (dial tcp
// <ip>:443) et le certificat (valid for <nom>). Le journal ne garde que la nature.
func noURL(err error) error {
	var dns *net.DNSError
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return errors.New("timeout")
	case errors.As(err, &dns):
		return errors.New("DNS resolution failed")
	case errors.As(err, &cert):
		return errors.New("TLS certificate rejected")
	case errors.As(err, &op):
		if op.Err != nil {
			var sys *os.SyscallError
			if errors.As(op.Err, &sys) {
				return fmt.Errorf("connection failed: %v", sys.Err)
			}
		}
		return errors.New("connection failed")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return errors.New("request failed")
	}
	return err
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def, lo, hi int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v >= lo && v <= hi {
		return v
	}
	return def
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
