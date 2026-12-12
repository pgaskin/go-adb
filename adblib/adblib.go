// Package adblib provides high-level ADB functionality.
package adblib

import (
	"cmp"
	"context"
	"crypto"
	"net"
	"time"

	"github.com/pgaskin/go-adb/adb/adbhost"
	"github.com/pgaskin/go-adb/adb/adbpair"
	"github.com/pgaskin/go-adb/adb/adbproto/atransport"
	"github.com/pgaskin/go-adb/adb/adbtcpip"
	"github.com/pgaskin/go-adb/adb/adbusb"
)

// Connect connects to an ADB device through an ADB server. If addr is empty,
// [adbhost.DefaultAddr] is used. If dev is empty, [adbhost.TransportAny] is
// used, and the dialer will be bound to the initially selected device for
// future connections. It is equivalent to using [adbhost.Server] and calling
// LoadFeatures.
func Connect(ctx context.Context, addr, serial string) (*adbhost.TransportDialer, error) {
	dlr := &adbhost.Dialer{
		Addr: cmp.Or(addr, adbhost.DefaultAddr),
	}
	if err := dlr.LoadFeatures(ctx); err != nil {
		return nil, err
	}
	var srv *adbhost.TransportDialer
	if serial == "" {
		srv = adbhost.StickyServer(dlr, adbhost.TransportAny) // sticky so we refer to the same device and connecting more devices doesn't make it start to fail
	} else {
		srv = adbhost.Server(dlr, adbhost.Serial(serial)) // not sticky so reconnecting the device doesn't cause connections to fail
	}
	if err := srv.LoadFeatures(ctx); err != nil {
		return nil, err
	}
	return srv, nil
}

// ConnectTCP connects directly to an ADB device listening on addr over TCP/IP
// (i.e., `adb tcpip` or wireless debugging), authenticating with key (or the
// user's ADB key if key is nil; see [adbhost.LoadUserKey]). If addr does not
// contain a port, [adbtcpip.DefaultPort] is used. It waits for the connection
// to be established.
//
// Note that if the key isn't authorized yet, this blocks until the user accepts
// it on the device or ctx is done. For more control (e.g., multiple keys,
// delayed acks, no waiting), use an [adbtcpip.Dialer] directly.
func ConnectTCP(ctx context.Context, addr string, key crypto.Signer) (*atransport.Transport, error) {
	key, err := userKey(key)
	if err != nil {
		return nil, err
	}
	return (&adbtcpip.Dialer{
		Config: &atransport.Config{Keys: []crypto.Signer{key}},
	}).Connect(ctx, addr)
}

// ConnectUSB connects directly to a USB ADB device, authenticating with key (or
// the user's ADB key if key is nil; see [adbhost.LoadUserKey]). If serial is
// empty, [adbusb.Any] is used. It waits for the connection to be established.
//
// Note that if the key isn't authorized yet, this blocks until the user accepts
// it on the device or ctx is done. For more control (e.g., multiple keys, other
// device selectors, delayed acks, no waiting), use an [adbusb.Dialer] directly.
func ConnectUSB(ctx context.Context, serial string, key crypto.Signer) (*atransport.Transport, error) {
	key, err := userKey(key)
	if err != nil {
		return nil, err
	}
	dev := adbusb.Any
	if serial != "" {
		dev = adbusb.Serial(serial)
	}
	return (&adbusb.Dialer{
		Config: &atransport.Config{Keys: []crypto.Signer{key}},
	}).Connect(ctx, dev)
}

// Pair pairs key (or the user's ADB key if key is nil; see
// [adbhost.LoadUserKey]) with the device waiting to be paired at addr using the
// pairing code (i.e., `adb pair`), and returns the device's GUID. Afterwards,
// the device will allow connections with the key over wireless debugging (see
// [ConnectTCP]) without the user needing to accept it.
//
// The address and pairing code are shown on the device when the user selects
// "Pair device with pairing code" in the wireless debugging settings. Note that
// the port isn't the same as the one for connecting to the device afterwards,
// which is shown on the main wireless debugging page.
//
// If the pairing code is wrong, the error is usually [adbpair.ErrWrongCode].
// Connecting to the device times out after 10 seconds, like ADB.
//
// For more control (e.g., the name shown on the device), or to find devices
// with mDNS, use an [adbpair.Client] directly.
func Pair(ctx context.Context, addr, code string, key crypto.Signer) (guid string, err error) {
	key, err = userKey(key)
	if err != nil {
		return "", err
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	return (&adbpair.Client{Key: key}).Pair(ctx, conn, code)
}

func userKey(key crypto.Signer) (crypto.Signer, error) {
	if key != nil {
		return key, nil
	}
	return adbhost.LoadUserKey()
}
