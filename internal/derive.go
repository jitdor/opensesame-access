package internal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// Credential purposes. Client and agent are separate derived key spaces, so an
// agent credential can never be used to register and a client credential can
// never read an allowlist. Rotation has no derived purpose: it is authenticated
// with the master itself (see RotateMessage), which has no epoch and therefore
// does not move when a chamber is re-keyed.
const (
	PurposeClient = "client"
	PurposeAgent  = "agent"
	// PurposeNode is the key space of per-node client credentials, so a node
	// credential can never verify as the chamber-wide one or vice versa.
	PurposeNode = "node"
)

// DeriveSecret produces the per-chamber credential for one purpose and epoch:
//
//	HMAC-SHA256(master, "<purpose>:<chamber>:<epoch>")
//
// This is what lets the hub authenticate a chamber it was never configured with:
// it derives the expected key from the chamber name in the request. Holding a
// derived secret reveals nothing about the master, so a client issued
// "client:vq:1" cannot compute the credential for another chamber, another
// purpose, or another epoch.
//
// Rotating a single chamber means bumping its epoch: previously issued
// credentials stop verifying once the hub stops accepting the older epoch.
func DeriveSecret(master []byte, purpose, chamber string, epoch uint32) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(purpose))
	mac.Write([]byte{':'})
	mac.Write([]byte(chamber))
	mac.Write([]byte{':'})
	mac.Write([]byte(strconv.FormatUint(uint64(epoch), 10)))
	sum := mac.Sum(nil)

	out := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(out, sum)
	return out
}

// DeriveNodeSecret produces one node's client credential for a chamber:
//
//	HMAC-SHA256(master, "node:<chamber>:<node>:<epoch>:<generation>")
//
// A node's credential moves with the chamber's epoch like every other, and
// with its own generation, which the hub bumps to revoke that node alone: the
// credential it held stops verifying, nothing else in the chamber changes, and
// the next generation is what to hand the machine if it is to come back.
func DeriveNodeSecret(master []byte, chamber, node string, epoch, generation uint32) []byte {
	mac := hmac.New(sha256.New, master)
	mac.Write([]byte(PurposeNode + ":" + chamber + ":" + node + ":" + strconv.FormatUint(uint64(epoch), 10) + ":" + strconv.FormatUint(uint64(generation), 10)))
	sum := mac.Sum(nil)

	out := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(out, sum)
	return out
}
