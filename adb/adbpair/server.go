package adbpair

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pgaskin/go-adb/adb/adbproto/aproto"
	"github.com/pgaskin/go-adb/adb/adbproto/pairconn"
)

const (
	// DefaultMaxAttempts is the default [Server.MaxAttempts], which is the
	// same as ADB.
	DefaultMaxAttempts = 20

	// DefaultMaxConns is the default [Server.MaxConns], which is the same as
	// ADB.
	DefaultMaxConns = 10
)

// ErrTooManyAttempts is returned by [Server.Serve] if there were too many
// failed pairing attempts.
var ErrTooManyAttempts = errors.New("too many failed pairing attempts")

// Server pairs a device with hosts.
//
// A pairing code should only be used for a single Serve call to prevent it from
// being brute-forced.
type Server struct {
	// GUID identifies the device to the host, which may use it to find the
	// device again later (see the package documentation). It is required.
	GUID string

	// Code is the pairing code hosts must know. It is required. ADB uses a
	// random six-digit number when pairing with a pairing code.
	Code string

	// Key is the key for the TLS certificate. If nil, a new one is generated
	// for every Serve or ServeConn call, like ADB. It doesn't need to be kept
	// or be the same as anything else since it isn't verified.
	Key crypto.Signer

	// Authorize, if not nil, is called with a host which knows the pairing
	// code. If it returns an error, the attempt is treated as a failed one.
	// Note that the host has already been given the GUID by then, and will
	// think it was paired successfully.
	Authorize func(ctx context.Context, host *Host) error

	// Failed, if not nil, is called for every failed pairing attempt.
	Failed func(addr net.Addr, err error)

	// MaxAttempts is the number of failed pairing attempts after which Serve
	// gives up. If zero, [DefaultMaxAttempts] is used. If negative, there is
	// no limit.
	MaxAttempts int

	// MaxConns is the maximum number of connections handled at once by Serve
	// (ones past it are closed immediately). If zero, [DefaultMaxConns] is
	// used. If negative, there is no limit.
	MaxConns int

	// Timeout, if nonzero, is the maximum amount of time a single pairing
	// attempt may take in Serve.
	//
	// This is non-standard behaviour.
	Timeout time.Duration
}

// Host is a host which was paired with a [Server].
type Host struct {
	// Key is the ADB public key to allow connections with.
	Key *aproto.PublicKey

	// Name is the name sent with the key (usually "user@host").
	Name string

	// Addr is the address the host paired from.
	Addr net.Addr
}

// Serve accepts connections from l until a host is paired successfully, then
// returns it. It does not close l, but if l doesn't support deadlines (i.e.,
// it isn't a [net.TCPListener] or [net.UnixListener]), it should be closed
// afterwards, since Serve can't stop waiting for the next connection otherwise.
//
// If there are too many failed attempts, [ErrTooManyAttempts] is returned.
// Otherwise, the error is from ctx or from accepting connections.
//
// To let hosts find the device, the address of l should be shown to the user
// along with the pairing code, and/or advertised with mDNS (see the package
// documentation).
func (s *Server) Serve(ctx context.Context, l net.Listener) (*Host, error) {
	key, err := s.key()
	if err != nil {
		return nil, err
	}

	type result struct {
		host *Host
		addr net.Addr
		err  error
	}
	var (
		wg       sync.WaitGroup
		results  = make(chan result)
		conns    = make(chan net.Conn)
		acceptCh = make(chan error, 1)
	)
	ctx, cancel := context.WithCancel(ctx)
	defer wg.Wait()
	defer cancel()

	// accept blocks, so it needs its own goroutine, which we interrupt using
	// the deadline (if supported) when we're done
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		for {
			conn, err := l.Accept()
			if err != nil {
				acceptCh <- err
				return
			}
			select {
			case conns <- conn:
			case <-ctx.Done():
				conn.Close()
				return
			}
		}
	}()
	if dl, ok := l.(interface{ SetDeadline(time.Time) error }); ok {
		defer func() {
			cancel() // so it doesn't wait for us to take a connection
			if dl.SetDeadline(time.Unix(1, 0)) == nil {
				<-accepting
				dl.SetDeadline(time.Time{})
			}
		}()
	}

	var (
		active      int
		attempts    int
		maxAttempts = cmp.Or(s.MaxAttempts, DefaultMaxAttempts)
		maxConns    = cmp.Or(s.MaxConns, DefaultMaxConns)
	)
	for {
		select {
		case <-ctx.Done():
			return nil, context.Cause(ctx)

		case err := <-acceptCh:
			return nil, err

		case conn := <-conns:
			if maxConns > 0 && active >= maxConns {
				conn.Close()
				continue
			}
			active++
			wg.Go(func() {
				cctx := ctx
				if s.Timeout > 0 {
					var cancel context.CancelFunc
					cctx, cancel = context.WithTimeout(ctx, s.Timeout)
					defer cancel()
				}
				host, err := s.serveConn(cctx, conn, key)
				select {
				case results <- result{host, conn.RemoteAddr(), err}:
				case <-ctx.Done():
				}
			})

		case res := <-results:
			active--
			if res.err == nil {
				return res.host, nil
			}
			if s.Failed != nil {
				s.Failed(res.addr, res.err)
			}
			if attempts++; maxAttempts > 0 && attempts >= maxAttempts {
				return nil, ErrTooManyAttempts
			}
		}
	}
}

// ServeConn handles a single pairing attempt from the host on the other end of
// conn. It always closes conn.
//
// If the pairing code is wrong, the error is usually [ErrWrongCode]. Note that
// unlike Serve, this does not limit the number of attempts.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) (*Host, error) {
	defer conn.Close()

	key, err := s.key()
	if err != nil {
		return nil, err
	}
	return s.serveConn(ctx, conn, key)
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn, key crypto.Signer) (*Host, error) {
	defer conn.Close()

	if s.GUID == "" {
		return nil, errors.New("no device guid")
	}
	cfg, err := tlsConfig(key)
	if err != nil {
		return nil, err
	}

	peer, err := exchange(ctx, tls.Server(conn, cfg), pairconn.Server, s.Code, pairconn.PeerInfo{
		Type: pairconn.PeerInfoDeviceGUID,
		Data: []byte(s.GUID),
	})
	if err != nil {
		return nil, err
	}
	if peer.Type != pairconn.PeerInfoPublicKey {
		return nil, fmt.Errorf("host sent unexpected peer info (%s)", peer.Type)
	}
	pkey, name, err := aproto.ParsePublicKey(peer.Data)
	if err != nil {
		return nil, fmt.Errorf("host sent invalid public key: %w", err)
	}
	host := &Host{
		Key:  pkey,
		Name: name,
		Addr: conn.RemoteAddr(),
	}
	if s.Authorize != nil {
		if err := s.Authorize(ctx, host); err != nil {
			return nil, err
		}
	}
	return host, nil
}

func (s *Server) key() (crypto.Signer, error) {
	if s.Key != nil {
		return s.Key, nil
	}
	key, err := aproto.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	return key, nil
}
