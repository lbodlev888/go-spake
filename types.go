package spake

import (
	"github.com/bwesterb/go-ristretto"
)

// constant point to blind the password
const mPoint string = "rqc6E/KcOd3LAFvk00i0wGqrm7CFCcNGHMvxHJNNEi4"
const nPoint string = "LNu0KrI/8PfD51gAt6SpMLUVlWumW3yubnvkzLRHKgg"

// Spake holds all state required for a SPAKE2 session, including ephemeral
// scalars, password-derived values, role information, transcript data,
// and the derived MAC key.
type Spake struct {
	s             ristretto.Scalar //random ephemeral scalar
	w             ristretto.Scalar //password as scalar
	blindingPoint ristretto.Point  //password multiplied to M or N
	macKey        []byte
	Role          bool
	rolePeer      bool
	x             []byte
	y             []byte
}
