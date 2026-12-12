// Package adbpair implements ADB-over-WiFi pairing.
//
// # Discovery
//
// This package only deals with the pairing connection itself. Finding the
// address to connect to (or advertising it) is done separately. Android does
// this with mDNS (DNS-SD):
//
//   - While a device is waiting to be paired, it advertises the pairing port as
//     a [ServiceType] service. If pairing with a pairing code, the instance
//     name is the device GUID.
//   - If pairing with a QR code, the host generates the instance name
//     ("studio-" followed by random characters) and the pairing code, and
//     displays them as a QR code containing "WIFI:T:ADB;S:<name>;P:<code>;;".
//     The device scans it and advertises the service with that instance name,
//     and the host waits for it to show up.
//   - While wireless debugging is enabled, the device advertises the port for
//     the ADB connection itself as a [ConnectServiceType] service, with an
//     instance name starting with the device GUID. This is what the host
//     connects to after pairing (the port is different from the pairing one,
//     and changes every time wireless debugging is enabled).
//
// The device GUID is "adb-<serial>-<random>" for Android devices.
//
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/docs/dev/adb_wifi.md;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
package adbpair

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/pgaskin/go-adb/adb/adbproto/aproto"
	"github.com/pgaskin/go-adb/adb/adbproto/pairconn"
)

const (
	// ServiceType is the mDNS service type devices advertise the pairing port
	// with.
	ServiceType = "_adb-tls-pairing._tcp"

	// ConnectServiceType is the mDNS service type devices advertise the
	// wireless debugging port with.
	ConnectServiceType = "_adb-tls-connect._tcp"
)

// ErrWrongCode is returned if pairing fails since the pairing codes don't
// match.
//
// Note that depending on timing, a wrong pairing code may also result in
// another error (e.g., if the other side closed the connection first).
var ErrWrongCode = pairconn.ErrAuth

// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/pairing_connection/pairing_connection.cpp;l=156-190;drc=1cf2f017d312f73b3dc53bda85ef2610e35a80e9
func tlsConfig(key crypto.Signer) (*tls.Config, error) {
	cert, err := aproto.GenerateCertificate(key)
	if err != nil {
		return nil, fmt.Errorf("generate certificate: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,

		Certificates: []tls.Certificate{{
			Certificate: [][]byte{cert},
			PrivateKey:  key,
		}},

		// authentication is done with pairing code, not cert
		InsecureSkipVerify: true,
		ClientAuth:         tls.RequireAnyClientCert,
	}, nil
}

func exchange(ctx context.Context, conn *tls.Conn, role pairconn.Role, code string, info pairconn.PeerInfo) (peer pairconn.PeerInfo, err error) {
	// note: this closes the underlying connection directly since there's
	// nothing left to read, and the tls close alert would block on a peer
	// which isn't reading anymore if the connection isn't buffered
	defer conn.NetConn().Close()

	// the connection doesn't get used for anything else, so just make
	// everything fail if the context is cancelled
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Unix(1, 0))
	})
	defer stop()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = context.Cause(ctx)
		}
	}()

	if err := conn.HandshakeContext(ctx); err != nil {
		return peer, fmt.Errorf("tls handshake: %w", err)
	}

	password, err := pairconn.Password([]byte(code), conn.ConnectionState())
	if err != nil {
		return peer, err
	}
	auth, err := pairconn.NewAuth(role, password, nil)
	if err != nil {
		return peer, err
	}

	// both sides write, then read, so do them at the same time in case the
	// underlying connection isn't buffered
	msg, err := roundtrip(conn, pairconn.PacketSPAKE2, auth.Message())
	if err != nil {
		return peer, fmt.Errorf("exchange spake2 message: %w", err)
	}
	if err := auth.Init(msg); err != nil {
		return peer, err
	}

	buf, err := info.MarshalBinary()
	if err != nil {
		return peer, err
	}
	if buf, err = auth.Encrypt(buf); err != nil {
		return peer, err
	}
	if buf, err = roundtrip(conn, pairconn.PacketPeerInfo, buf); err != nil {
		return peer, fmt.Errorf("exchange peer info: %w", err)
	}
	if buf, err = auth.Decrypt(buf); err != nil {
		return peer, err
	}
	if err := peer.UnmarshalBinary(buf); err != nil {
		return peer, err
	}
	return peer, nil
}

// roundtrip writes a packet while reading one of the same type.
func roundtrip(conn *tls.Conn, typ pairconn.PacketType, payload []byte) ([]byte, error) {
	werr := make(chan error, 1)
	go func() {
		werr <- pairconn.WritePacket(conn, typ, payload)
	}()
	buf, rerr := pairconn.ReadPacketType(conn, typ)
	if rerr != nil {
		// don't wait for the write if the peer isn't reading (the caller
		// closes the connection, which unblocks it)
		select {
		case err := <-werr:
			return nil, errors.Join(rerr, err)
		default:
			return nil, rerr
		}
	}
	if err := <-werr; err != nil {
		return nil, err
	}
	return buf, nil
}
