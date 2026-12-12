package pairconn

// https://boringssl.googlesource.com/boringssl/+/e9c7cc6aa4d3b755410958b2b9432b3e1e770956/crypto/curve25519/spake25519.cc
// https://boringssl.googlesource.com/boringssl/+/e9c7cc6aa4d3b755410958b2b9432b3e1e770956/include/openssl/curve25519.h

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"filippo.io/edwards25519"
)

// note: I'm trying to keep the structure similar to BoringSSL

// spake2 implements the variant of SPAKE2 over edwards25519 from BoringSSL,
// which predates and isn't compatible with RFC 9382.
type spake2 struct {
	role         spake2Role
	myName       []byte
	theirName    []byte
	private      *edwards25519.Scalar // without the cofactor
	password     *edwards25519.Scalar // without the cofactor
	passwordHash [sha512.Size]byte
	msg          [spake2MsgSize]byte
	done         bool
}

type spake2Role int

const (
	spake2Alice spake2Role = iota
	spake2Bob
)

const (
	spake2MsgSize = 32
	spake2KeySize = sha512.Size
)

func newSPAKE2(role spake2Role, myName, theirName, password []byte, rand io.Reader) (*spake2, error) {
	// BoringSSL multiplies both the private scalar and the password scalar by the
	// cofactor (the latter by adding multiples of the group order, since it was
	// forgotten originally and had to stay compatible) so points of small order
	// cancel out. Neither is a canonical scalar afterwards, so we keep them divided
	// by the cofactor, and multiply the points by it instead, which is equivalent.

	s := &spake2{
		role:      role,
		myName:    myName,
		theirName: theirName,
	}

	var random [64]byte
	if _, err := io.ReadFull(rand, random[:]); err != nil {
		return nil, err
	}
	private, err := edwards25519.NewScalar().SetUniformBytes(random[:])
	if err != nil {
		return nil, err
	}
	s.private = private

	s.passwordHash = sha512.Sum512(password)
	if s.password, err = spake2PasswordScalar(s.passwordHash); err != nil {
		return nil, err
	}

	// P* = private*8*B + password*8*(M or N)
	p := new(edwards25519.Point).ScalarBaseMult(s.private)
	p.MultByCofactor(p)
	p.Add(p, s.mask(true))
	copy(s.msg[:], p.Bytes())

	return s, nil
}

func (s *spake2) Message() []byte {
	return s.msg[:]
}

func (s *spake2) Process(theirMsg []byte) ([]byte, error) {
	if s.done {
		return nil, errors.New("spake2: already processed message")
	}
	s.done = true

	if len(theirMsg) != spake2MsgSize {
		return nil, fmt.Errorf("spake2: invalid message size %d", len(theirMsg))
	}
	q, err := new(edwards25519.Point).SetBytes(theirMsg)
	if err != nil {
		return nil, errors.New("spake2: invalid message (not on curve)")
	}

	// K = private*8*(Q* - password*8*(N or M))
	q.Subtract(q, s.mask(false))
	q.MultByCofactor(q)
	q.ScalarMult(s.private, q)
	shared := q.Bytes()

	h := sha512.New()
	write := func(b []byte) {
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	if s.role == spake2Alice {
		write(s.myName)
		write(s.theirName)
		write(s.msg[:])
		write(theirMsg)
	} else {
		write(s.theirName)
		write(s.myName)
		write(theirMsg)
		write(s.msg[:])
	}
	write(shared)
	write(s.passwordHash[:])
	return h.Sum(make([]byte, 0, spake2KeySize)), nil
}

func (s *spake2) mask(mine bool) *edwards25519.Point {
	p := spake2N
	if (s.role == spake2Alice) == mine {
		p = spake2M
	}
	mask := new(edwards25519.Point).MultByCofactor(p)
	return mask.ScalarMult(s.password, mask)
}

func spake2PasswordScalar(hash [sha512.Size]byte) (*edwards25519.Scalar, error) {
	// BoringSSL reduces the hash modulo the group order, then adds multiples of
	// the order to it until it is a multiple of the cofactor.

	reduced, err := edwards25519.NewScalar().SetUniformBytes(hash[:])
	if err != nil {
		return nil, err
	}

	// little-endian to big-endian
	b := reduced.Bytes()
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	n := new(big.Int).SetBytes(b)

	order := new(big.Int).Set(spake2Order)
	for bit := range 3 {
		if n.Bit(bit) != 0 {
			n.Add(n, order)
		}
		order.Lsh(order, 1)
	}
	n.Rsh(n, 3) // it's less than 8*order, so this is less than the order

	b = n.FillBytes(make([]byte, 32))
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return edwards25519.NewScalar().SetCanonicalBytes(b)
}

var (
	// spake2M and spake2N are the points used to mask the messages.
	spake2M = spake2Point([32]byte{
		0x5a, 0xda, 0x7e, 0x4b, 0xf6, 0xdd, 0xd9, 0xad, 0xb6, 0x62, 0x6d, 0x32, 0x13, 0x1c, 0x6b, 0x5c,
		0x51, 0xa1, 0xe3, 0x47, 0xa3, 0x47, 0x8f, 0x53, 0xcf, 0xcf, 0x44, 0x1b, 0x88, 0xee, 0xd1, 0x2e,
	})
	spake2N = spake2Point([32]byte{
		0x10, 0xe3, 0xdf, 0x0a, 0xe3, 0x7d, 0x8e, 0x7a, 0x99, 0xb5, 0xfe, 0x74, 0xb4, 0x46, 0x72, 0x10,
		0x3d, 0xbd, 0xdc, 0xbd, 0x06, 0xaf, 0x68, 0x0d, 0x71, 0x32, 0x9a, 0x11, 0x69, 0x3b, 0xc7, 0x78,
	})

	// spake2Order is the order of the prime-order subgroup of edwards25519.
	spake2Order, _ = new(big.Int).SetString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
)

func spake2Point(b [32]byte) *edwards25519.Point {
	p, err := new(edwards25519.Point).SetBytes(b[:])
	if err != nil {
		panic(err)
	}
	return p
}
