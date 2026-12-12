// Package pairconn implements the low-level parts of the ADB pairing protocol.
//
// Pairing is separate from the ADB protocol itself, and is done over a TLS 1.3
// connection to a temporary port on the device using unverified self-signed
// certificate which (verification is done using SPAKE2 bound to the TLS session
// using exported keying material). After verification, the host sends its ADB
// public key, which the device then allows to connect, and the device sends its
// GUID, which the host uses to re-discover the device over mTLS later.
package pairconn

// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/pairing_connection/pairing_connection.cpp;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/pairing_connection/include/adb/pairing/pairing_connection.h;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/proto/pairing.proto;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/tls/tls_connection.cpp;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Role is a side of the pairing connection.
type Role int

const (
	// Client is the side which connects (i.e., the host).
	Client Role = iota
	// Server is the side which listens (i.e., the device).
	Server
)

func (r Role) String() string {
	switch r {
	case Client:
		return "client"
	case Server:
		return "server"
	}
	return fmt.Sprintf("Role(%d)", int(r))
}

const (
	// Version is the packet header version.
	Version = 1

	// HeaderSize is the size of an encoded packet header.
	HeaderSize = 6

	// MaxPayloadSize is the maximum size of a packet payload.
	MaxPayloadSize = PeerInfoSize * 2

	// PeerInfoSize is the size of an encoded [PeerInfo].
	PeerInfoSize = 8192

	// ExportedKeySize is the amount of keying material exported from the TLS
	// session for [Password].
	ExportedKeySize = 64

	// ExportedKeyLabel is the label used to export keying material from the
	// TLS session for [Password].
	ExportedKeyLabel = "adb-label\x00" // yes, it has null byte
)

// PacketType is the type of a pairing packet.
type PacketType uint8

const (
	// PacketSPAKE2 contains the SPAKE2 message (see [Auth.Message]).
	PacketSPAKE2 PacketType = 0
	// PacketPeerInfo contains the encrypted [PeerInfo] (see [Auth.Encrypt]).
	PacketPeerInfo PacketType = 1
)

func (t PacketType) String() string {
	switch t {
	case PacketSPAKE2:
		return "SPAKE2_MSG"
	case PacketPeerInfo:
		return "PEER_INFO"
	}
	return fmt.Sprintf("PacketType(%d)", uint8(t))
}

// Header is a pairing packet header.
type Header struct {
	Version uint8
	Type    PacketType
	Length  uint32 // payload size
}

// AppendBinary appends the encoded header to b.
func (h Header) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, h.Version, byte(h.Type))
	b = binary.BigEndian.AppendUint32(b, h.Length)
	return b, nil
}

// MarshalBinary encodes the header.
func (h Header) MarshalBinary() ([]byte, error) {
	return h.AppendBinary(make([]byte, 0, HeaderSize))
}

// UnmarshalBinary decodes a header, and checks that it is valid.
func (h *Header) UnmarshalBinary(b []byte) error {
	if len(b) != HeaderSize {
		return fmt.Errorf("invalid header size %d", len(b))
	}
	*h = Header{
		Version: b[0],
		Type:    PacketType(b[1]),
		Length:  binary.BigEndian.Uint32(b[2:]),
	}
	if h.Version != Version {
		return fmt.Errorf("unsupported packet version %d", h.Version)
	}
	if h.Type != PacketSPAKE2 && h.Type != PacketPeerInfo {
		return fmt.Errorf("unknown packet type %d", uint8(h.Type))
	}
	if h.Length == 0 || h.Length > MaxPayloadSize {
		return fmt.Errorf("invalid payload size %d", h.Length)
	}
	return nil
}

// WritePacket writes a packet to w (usually a [tls.Conn]).
func WritePacket(w io.Writer, typ PacketType, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxPayloadSize {
		return fmt.Errorf("invalid payload size %d", len(payload))
	}
	b, _ := Header{
		Version: Version,
		Type:    typ,
		Length:  uint32(len(payload)),
	}.AppendBinary(make([]byte, 0, HeaderSize+len(payload)))
	_, err := w.Write(append(b, payload...))
	return err
}

// ReadPacket reads a packet from r (usually a [tls.Conn]).
func ReadPacket(r io.Reader) (PacketType, []byte, error) {
	var (
		buf [HeaderSize]byte
		hdr Header
	)
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, nil, err
	}
	if err := hdr.UnmarshalBinary(buf[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, hdr.Length)
	if _, err := io.ReadFull(r, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return hdr.Type, payload, nil
}

// ReadPacketType is like [ReadPacket], but fails if the packet isn't of the
// specified type.
func ReadPacketType(r io.Reader, typ PacketType) ([]byte, error) {
	t, payload, err := ReadPacket(r)
	if err != nil {
		return nil, err
	}
	if t != typ {
		return nil, fmt.Errorf("unexpected %s packet (expected %s)", t, typ)
	}
	return payload, nil
}

// PeerInfoType is the type of a [PeerInfo].
type PeerInfoType uint8

const (
	// PeerInfoPublicKey is an ADB public key in the same format as adbkey.pub
	// (see aproto.AppendPublicKey). It is sent by the client.
	PeerInfoPublicKey PeerInfoType = 0
	// PeerInfoDeviceGUID is the GUID of the device. It is sent by the server.
	PeerInfoDeviceGUID PeerInfoType = 1
)

func (t PeerInfoType) String() string {
	switch t {
	case PeerInfoPublicKey:
		return "ADB_RSA_PUB_KEY"
	case PeerInfoDeviceGUID:
		return "ADB_DEVICE_GUID"
	}
	return fmt.Sprintf("PeerInfoType(%d)", uint8(t))
}

// PeerInfo is the information exchanged once both sides are authenticated.
type PeerInfo struct {
	Type PeerInfoType

	// Data is the value. ADB treats it as a null-terminated string, so it must
	// not contain null bytes, and must be shorter than PeerInfoSize-1.
	Data []byte
}

// MarshalBinary encodes the peer info. The result is always [PeerInfoSize]
// bytes.
func (p PeerInfo) MarshalBinary() ([]byte, error) {
	if len(p.Data) > PeerInfoSize-2 {
		return nil, fmt.Errorf("peer info too long (%d bytes)", len(p.Data))
	}
	if bytes.IndexByte(p.Data, 0) != -1 {
		return nil, errors.New("peer info contains null byte")
	}
	b := make([]byte, PeerInfoSize)
	b[0] = byte(p.Type)
	copy(b[1:], p.Data)
	return b, nil
}

// UnmarshalBinary decodes a peer info. The data ends at the first null byte.
func (p *PeerInfo) UnmarshalBinary(b []byte) error {
	if len(b) != PeerInfoSize {
		return fmt.Errorf("invalid peer info size %d", len(b))
	}
	data := b[1:]
	if i := bytes.IndexByte(data, 0); i != -1 {
		data = data[:i]
	}
	*p = PeerInfo{
		Type: PeerInfoType(b[0]),
		Data: bytes.Clone(data),
	}
	return nil
}

// Password returns the password to use for [NewAuth], which is the pairing
// code followed by keying material exported from the TLS session the pairing
// is being done over. The handshake must be complete, and it must be TLS 1.3.
func Password(code []byte, cs tls.ConnectionState) ([]byte, error) {
	if len(code) == 0 {
		return nil, errors.New("empty pairing code")
	}
	if !cs.HandshakeComplete {
		return nil, errors.New("tls handshake not complete")
	}
	if cs.Version != tls.VersionTLS13 {
		return nil, fmt.Errorf("unsupported tls version %s", tls.VersionName(cs.Version))
	}
	ekm, err := cs.ExportKeyingMaterial(ExportedKeyLabel, nil, ExportedKeySize)
	if err != nil {
		return nil, fmt.Errorf("export keying material: %w", err)
	}
	return append(bytes.Clone(code), ekm...), nil
}
