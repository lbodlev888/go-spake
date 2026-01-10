package spake

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"github.com/bwesterb/go-ristretto"
)

const protoVersion string = "spake-v1"

// Start initializes the SPAKE2 exchange by generating an ephemeral scalar,
// deriving the password scalar, computing the blinded public point (X),
// and returning the serialized message to send to the peer.
func (sp *Spake) Start(password []byte) ([]byte, error) {
	sp.s.Rand()
	var p ristretto.Point
	p.ScalarMultBase(&sp.s)

	var err error
	if sp.Role {
		sp.blindingPoint, err = pointFromBase64(mPoint)
	} else {
		sp.blindingPoint, err = pointFromBase64(nPoint)
	}
	if err != nil {
		return nil, err
	}
	sp.w.SetBytes(deriveBytes(password))
	sp.blindingPoint.ScalarMult(&sp.blindingPoint, &sp.w)

	p.Add(&p, &sp.blindingPoint) //this is mathematically X

	sp.x = make([]byte, 32)
	copy(sp.x, p.Bytes())

	result := make([]byte, 0, 33)
	result = append(result, p.Bytes()...)
	result = append(result, boolToByte(sp.Role))

	return result, nil //constant 33 byte message
}

// Finish completes the SPAKE2 key exchange by processing the peer's message,
// removing the password blinding, deriving the shared secret, and
// generating the MAC key used for authentication.
func (sp *Spake) Finish(remoteData []byte) ([]byte, error) {
	if len(remoteData) != 33 {
		return nil, fmt.Errorf("Invalid remote data length")
	}
	var raw_point [32]byte
	sp.y = make([]byte, 32)
	copy(raw_point[:], remoteData)
	copy(sp.y, raw_point[:])
	remoteData = remoteData[32:]

	remoteRole := byteToBool(remoteData[0])
	if remoteRole == sp.Role {
		return nil, fmt.Errorf("Same role on both parties. Need to differ")
	}
	sp.rolePeer = remoteRole

	var remoteP ristretto.Point
	ok := remoteP.SetBytes(&raw_point)
	if !ok {
		return nil, fmt.Errorf("Could not import ristretto point")
	}

	var remoteBlindingPoint ristretto.Point
	var err error
	if sp.Role {
		remoteBlindingPoint, err = pointFromBase64(nPoint)
	} else {
		remoteBlindingPoint, err = pointFromBase64(mPoint)
	}
	if err != nil {
		return nil, err
	}
	remoteBlindingPoint.ScalarMult(&remoteBlindingPoint, &sp.w)

	remoteP.Sub(&remoteP, &remoteBlindingPoint)
	remoteP.ScalarMult(&remoteP, &sp.s)

	sp.macKey, err = hkdf.Key(sha256.New, remoteP.Bytes(), nil, protoVersion+"-mac", 32)
	if err != nil {
		return nil, err
	}
	
	return remoteP.Bytes(), nil
}

// getTranscript builds the protocol transcript in a deterministic order,
// including protocol version, roles, and exchanged points,
// used as input for MAC computation.
func (sp *Spake) getTranscript() []byte {
	transcript := bytes.NewBuffer(nil)
	transcript.WriteString(protoVersion)
	transcript.WriteByte(boolToByte(true))
	transcript.WriteByte(boolToByte(false))

	if sp.Role {
		transcript.Write(sp.x)
		transcript.Write(sp.y)
	} else {
		transcript.Write(sp.y)
		transcript.Write(sp.x)
	}
	return transcript.Bytes()
}

// GetLetter computes the authentication MAC over the SPAKE2 transcript
// using the derived MAC key, proving possession of the shared secret.
func (sp *Spake) GetLetter() []byte {
	h := hmac.New(sha256.New, sp.macKey)

	h.Write(sp.getTranscript())

	mac := h.Sum(nil)

	return mac //constant 32 byte message
}

// CheckLetter verifies the peer’s authentication MAC against the local
// transcript and MAC key, confirming mutual authentication.
func (sp *Spake) CheckLetter(letter []byte) bool {
	h := hmac.New(sha256.New, sp.macKey)

	h.Write(sp.getTranscript())

	mac := h.Sum(nil)
	return hmac.Equal(mac, letter)
}
