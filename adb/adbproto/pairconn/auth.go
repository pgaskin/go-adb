package pairconn

// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/pairing_auth/pairing_auth.cpp;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/pairing_auth/aes_128_gcm.cpp;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MessageSize is the size of the message returned by [Auth.Message].
const MessageSize = spake2MsgSize

// ErrAuth is returned by [Auth.Decrypt] if the data couldn't be decrypted,
// which usually means the pairing codes don't match.
var ErrAuth = errors.New("pairing authentication failed (wrong pairing code?)")

// Auth authenticates the peer using a password, and encrypts the data exchanged
// with it. It can only be used for a single pairing attempt.
//
// The peer is authenticated implicitly (if the passwords don't match, the sides
// end up with different keys, and Decrypt fails).
type Auth struct {
	spake  *spake2 // nil once Init has been called
	msg    []byte
	aead   cipher.AEAD
	encSeq uint64
	decSeq uint64
}

// NewAuth creates an Auth for the specified role and password (see [Password]),
// using random bytes from random (or [crypto/rand.Reader] if nil).
func NewAuth(role Role, password []byte, random io.Reader) (*Auth, error) {
	if len(password) == 0 {
		return nil, errors.New("empty password")
	}
	if random == nil {
		random = rand.Reader
	}
	var spake *spake2
	var err error
	switch role {
	case Client:
		spake, err = newSPAKE2(spake2Alice, []byte(clientName), []byte(serverName), password, random)
	case Server:
		spake, err = newSPAKE2(spake2Bob, []byte(serverName), []byte(clientName), password, random)
	default:
		return nil, fmt.Errorf("invalid role %d", int(role))
	}
	if err != nil {
		return nil, err
	}
	return &Auth{spake: spake, msg: spake.Message()}, nil
}

// Message returns the message to send to the peer in a [PacketSPAKE2] packet.
func (a *Auth) Message() []byte {
	return a.msg
}

// Init sets up the encryption using the message received from the peer. It can
// only be called once (even if it fails).
func (a *Auth) Init(theirMessage []byte) error {
	if a.spake == nil {
		return errors.New("already initialized")
	}
	spake := a.spake
	a.spake = nil

	material, err := spake.Process(theirMessage)
	if err != nil {
		return err
	}
	a.aead, err = newAEAD(material)
	return err
}

// Encrypt encrypts data to send to the peer in a [PacketPeerInfo] packet. Init
// must have been called successfully. Messages must be decrypted by the peer in
// the same order.
func (a *Auth) Encrypt(data []byte) ([]byte, error) {
	if a.aead == nil {
		return nil, errors.New("not initialized")
	}
	out := a.aead.Seal(nil, a.nonce(a.encSeq), data, nil)
	a.encSeq++
	return out, nil
}

// Decrypt decrypts data received from the peer. Init must have been called
// successfully. If the data isn't valid, [ErrAuth] is returned.
func (a *Auth) Decrypt(data []byte) ([]byte, error) {
	if a.aead == nil {
		return nil, errors.New("not initialized")
	}
	out, err := a.aead.Open(nil, a.nonce(a.decSeq), data, nil)
	if err != nil {
		return nil, ErrAuth
	}
	a.decSeq++
	return out, nil
}

// nonce returns the nonce for a message. Note that both directions use the same
// key and count from zero, like ADB.
func (a *Auth) nonce(seq uint64) []byte {
	nonce := make([]byte, a.aead.NonceSize())
	binary.LittleEndian.PutUint64(nonce, seq)
	return nonce
}

// newAEAD derives the key from the SPAKE2 key.
func newAEAD(material []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, material, nil, hkdfInfo, aesKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

const (
	// the names include the null terminator, like ADB (which uses sizeof)
	clientName = "adb pair client\x00"
	serverName = "adb pair server\x00"

	hkdfInfo   = "adb pairing_auth aes-128-gcm key"
	aesKeySize = 16
)
