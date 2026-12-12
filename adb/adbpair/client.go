package adbpair

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"

	"github.com/pgaskin/go-adb/adb/adbproto/aproto"
	"github.com/pgaskin/go-adb/adb/adbproto/pairconn"
)

// Client pairs a host with devices.
type Client struct {
	// Key is the ADB key to pair, which the device will allow connections
	// with afterwards. It must be an RSA key.
	Key crypto.Signer

	// Name is the name sent with the public key, which the device shows in
	// the list of paired devices. If empty, "user@host" is used, like ADB.
	Name string

	// Device, if not nil, is called with the device's GUID after the pairing
	// code is verified. If it returns an error, Pair fails with it. Note that
	// the device has already been given the key by then.
	Device func(ctx context.Context, guid string) error
}

// Pair pairs a with the pairing code, and returns the device's GUID. It always
// closes conn.
//
// If the pairing code is wrong, the error is usually [ErrWrongCode].
//
// The address to connect to is shown on the device along with the pairing code,
// or can be found using mDNS (see the package documentation). Note that it is
// not the same as the one for connecting to the device afterwards.
func (c *Client) Pair(ctx context.Context, conn net.Conn, code string) (guid string, err error) {
	defer conn.Close()

	if c.Key == nil {
		return "", errors.New("no key to pair")
	}
	pub, ok := c.Key.Public().(*rsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("unsupported key type %T", c.Key.Public())
	}
	pkey, err := aproto.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	name := c.Name
	if name == "" {
		name = defaultName()
	}
	cfg, err := tlsConfig(c.Key)
	if err != nil {
		return "", err
	}

	peer, err := exchange(ctx, tls.Client(conn, cfg), pairconn.Client, code, pairconn.PeerInfo{
		Type: pairconn.PeerInfoPublicKey,
		Data: aproto.AppendPublicKey(nil, pkey, name),
	})
	if err != nil {
		return "", err
	}
	if peer.Type != pairconn.PeerInfoDeviceGUID {
		return "", fmt.Errorf("paired, but device sent unexpected response (%s)", peer.Type)
	}
	guid = string(peer.Data)
	if c.Device != nil {
		if err := c.Device(ctx, guid); err != nil {
			return "", err
		}
	}
	return guid, nil
}

// defaultName returns "user@host" like ADB.
func defaultName() string {
	username := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}
	hostname := "unknown"
	if h, err := os.Hostname(); err == nil && h != "" {
		hostname = h
	}
	return username + "@" + hostname
}
