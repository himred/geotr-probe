// Package proto : format des taches echangees entre le hub et l'agent, et leur
// signature. Partage par les deux programmes pour qu'ils ne puissent pas diverger.
//
// Le hub signe chaque tache en Ed25519 ; l'agent embarque la cle publique du hub et
// refuse toute tache non signee, expiree, deja vue ou destinee a une autre sonde.
// TLS chiffre deja le transport : la signature protege l'agent meme si ce transport
// etait detourne (DNS, certificat frauduleux, proxy qui dechiffre).
package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Version du protocole : le hub refuse un agent qui en parle une autre.
const Version = 1

// Job : une tache de traceroute.
type Job struct {
	ID      string `json:"id"`
	KeyID   string `json:"key_id"` // destinataire : debut du sha256 de la cle de l'agent
	Target  string `json:"target"`
	Family  int    `json:"family"` // 4, 6, ou 0 = IPv4 de preference
	Count   int    `json:"count"`
	Expires int64  `json:"exp"` // unix : l'agent refuse une tache plus ancienne
}

// Envelope : la tache telle qu'elle circule, avec sa signature.
type Envelope struct {
	Payload string `json:"payload"` // JSON du Job, en base64
	Sig     string `json:"sig"`     // signature Ed25519 de Payload (octets decodes)
}

// KeyHash : empreinte stockee par le hub. La cle elle-meme
// n'est jamais conservee cote serveur.
func KeyHash(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

// KeyID : identifiant court du destinataire, inscrit dans chaque tache.
func KeyID(key string) string { return KeyHash(key)[:16] }

func Sign(priv ed25519.PrivateKey, j Job) (Envelope, error) {
	b, err := json.Marshal(j)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		Payload: base64.StdEncoding.EncodeToString(b),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b)),
	}, nil
}

var (
	ErrSignature = errors.New("bad signature")
	ErrExpired   = errors.New("expired job")
	ErrNotForMe  = errors.New("job addressed to another probe")
)

// Open verifie la signature, l'expiration et le destinataire, et rend la tache.
func Open(pub ed25519.PublicKey, e Envelope, keyID string, now time.Time) (Job, error) {
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return Job{}, ErrSignature
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, b, sig) {
		return Job{}, ErrSignature
	}
	var j Job
	if err := json.Unmarshal(b, &j); err != nil {
		return Job{}, ErrSignature
	}
	if now.Unix() > j.Expires {
		return Job{}, ErrExpired
	}
	if j.KeyID != keyID {
		return Job{}, ErrNotForMe
	}
	return j, nil
}
