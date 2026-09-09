package aproto

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ErrFlowControl is the error returned by [LocalSocket.Read] if the peer sent
// more data than we allowed it to (i.e., it is buggy or malicious).
//
// This is non-standard behaviour (stock adb just breaks...).
var ErrFlowControl = errors.New("peer violated flow control")

// LocalSocket is a stream which reads from the aproto client (i.e., receives
// A_WRTE/A_CLSE packets and sends A_OKAY ones). It is safe for concurrent use.
//
// Acks are sent with SendAsync, and Handle never waits for data to be read (a
// peer which sends more than it is allowed to fails the stream instead), so
// neither Read nor Handle ever blocks on the underlying connection or on user
// code (which is what allows two sessions to be connected back-to-back without
// deadlocking, and stops a misbehaving peer from stalling the session; see
// [Session.Send]).
//
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/sockets.cpp;drc=bef3d190db435c27fa76b9ed1b8d732de769ee1b
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/docs/dev/asocket.md;drc=2cbf5915385eb975e1cb07eb4605cd9a4f56f3c7
type LocalSocket struct {
	Local  uint32
	Remote uint32

	MaxPayload uint32                                                                                 // required
	DelayedAck uint32                                                                                 // required, zero if delayed ack disabled
	Send       func(cmd Command, arg0 uint32, arg1 uint32, data []byte, cancel <-chan struct{}) error // required, see [Session.Send]
	SendAsync  func(cmd Command, arg0 uint32, arg1 uint32, data []byte)                               // required, see [Session.SendAsync]

	deadline deadline
	closer   closer

	mu         sync.Mutex
	buf        []byte // ring buffer, grown on demand up to the window
	off        int    // start of data
	len        int    // length of data (wraps)
	eof        bool
	err        error         // if non-nil, the reason for the eof (instead of io.EOF)
	notifyData chan struct{} // 1-buffered, poked when data is added, closed on eof
}

var _ io.ReadCloser = (*LocalSocket)(nil)

func (r *LocalSocket) initLocked() {
	if r.Local == 0 || r.Remote == 0 || r.MaxPayload == 0 || r.Send == nil || r.SendAsync == nil {
		panic("local socket missing required fields")
	}
	if r.notifyData == nil {
		r.notifyData = make(chan struct{}, 1)
	}
}

// window returns the amount of data the peer is allowed to have in flight,
// which is also the maximum size of the buffer.
func (r *LocalSocket) window() int {
	return int(cmp.Or(r.DelayedAck, r.MaxPayload))
}

// Handle handles a packet. It does not keep references to the packet payload
// after returning. It must not be called concurrently (if you are trying to,
// you are doing something wrong since an Conn's Read can't be used concurrently
// either). It never blocks.
//
// If the peer sends more data than it is allowed to (i.e., before we ack the
// previous packet if not using delayed acks, or more than the window if using
// them), it returns [ErrFlowControl] and fails the stream (future reads return
// the error once the buffered data is consumed). The caller should then close
// the stream. This is non-standard, but better than simply breaking like stock
// ADB.
func (r *LocalSocket) Handle(pkt Packet) error {
	if pkt.Command != A_WRTE && pkt.Command != A_CLSE {
		return nil
	}
	if r.Local != pkt.Arg1 || !(r.Remote == pkt.Arg0 || (pkt.Command == A_CLSE && pkt.Arg0 == 0)) {
		return nil // note: adb accepts legacy CLSE(0, remote-id) as a normal close for backwards compat
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.initLocked()

	if pkt.Command == A_CLSE {
		r.failLocked(nil)
		return nil
	}

	if r.eof {
		return nil // the peer already closed it (or we failed it)
	}

	// if the read side is closed, discard the data, but still ack it so the
	// peer doesn't block (like a TCP shutdown(SHUT_RD))
	if r.closer.IsClosed() {
		r.ack(len(pkt.Payload))
		return nil
	}

	// check the flow control (if not using delayed acks, the peer must wait
	// for us to ack the previous packet, which we only do once it has been
	// consumed entirely, so the buffer must be empty)
	b := pkt.Payload
	if (r.DelayedAck == 0 && r.len != 0) || len(b) > r.window()-r.len {
		// instead of allowing the client to make the entire session read loop
		// fail, make the reader get ErrFlowControl after any remaining data,
		// who can then send an A_CLSE to the peer for the stream (allowing the
		// underlying session/transport to continue working properly)
		r.failLocked(ErrFlowControl)
		return ErrFlowControl
	}

	// if not using delayed acks, the peer waits for an ack for every packet
	// before sending the next one, even if it's empty (stock adb never sends
	// them, but acks them)
	if len(b) == 0 {
		if r.DelayedAck == 0 {
			r.ack(0)
		}
		return nil
	}

	// grow the buffer if needed (it starts out empty so we don't allocate the
	// entire window for every stream up front)
	if need := r.len + len(b); need > len(r.buf) {
		r.growLocked(need)
	}

	// copy data to the ring buffer
	o := r.off + r.len
	if o >= len(r.buf) {
		o -= len(r.buf)
	}
	x := copy(r.buf[o:], b)
	if x < len(b) {
		copy(r.buf, b[x:])
	}
	r.len += len(b)

	// wake up a pending reader, if any
	select {
	case r.notifyData <- struct{}{}:
	default:
	}
	return nil
}

// growLocked grows the buffer to hold at least need bytes (which must not be
// more than the window), preserving the buffered data.
func (r *LocalSocket) growLocked(need int) {
	size := max(need, min(2*len(r.buf), r.window()))
	buf := make([]byte, size)
	if r.len != 0 {
		x := copy(buf, r.buf[r.off:min(r.off+r.len, len(r.buf))])
		if x < r.len {
			copy(buf[x:], r.buf[:r.len-x])
		}
	}
	r.buf = buf
	r.off = 0
}

// failLocked marks the stream as ended (with err, or io.EOF if nil), waking up
// all pending and future readers.
func (r *LocalSocket) failLocked(err error) {
	if !r.eof {
		r.eof = true
		r.err = err
		close(r.notifyData)
	}
}

// Read reads data from the stream up to len(b), returning the number of bytes
// read (n > 0). On EOF, it returns (0, io.EOF), or (0, [ErrFlowControl]) if the
// peer misbehaved.
func (r *LocalSocket) Read(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.initLocked()

	// check if closed
	if r.closer.IsClosed() {
		return 0, net.ErrClosed
	}

	if len(b) == 0 {
		return 0, nil
	}

	// wait for data to be available
	for r.len == 0 && !r.eof {
		r.mu.Unlock()
		select {
		case <-r.deadline.Done():
			r.mu.Lock()
			return 0, os.ErrDeadlineExceeded
		case <-r.closer.Closed():
			r.mu.Lock()
			return 0, net.ErrClosed
		case <-r.notifyData:
		}
		r.mu.Lock()
	}

	// handle eof
	if r.len == 0 && r.eof {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}

	// copy data from the ring buffer (and ack it)
	n := min(r.len, len(b))
	x := copy(b[:n], r.buf[r.off:])
	if x < n {
		copy(b[x:n], r.buf)
	}
	if r.DelayedAck != 0 || r.len == n {
		// if not delayed ack, only send an okay once we've consumed the entire
		// packet (the peer will send another one as soon as we ack, and we
		// only have room for one)
		r.ack(n)
	}
	r.len -= n
	r.off += n
	if r.off >= len(r.buf) {
		r.off -= len(r.buf)
	}

	// wake up another pending reader, if any (the !r.eof check is critical,
	// otherwise we may double-close the channel for a partial read after eof)
	if r.len != 0 && !r.eof {
		select {
		case r.notifyData <- struct{}{}:
		default:
		}
	}

	return n, nil
}

// SetDeadline sets the deadline for future and pending Read calls. A zero value
// for t means Read will not time out.
//
// The deadline does not propagate to sending the ACKs; it only affects the time
// to wait for the data to arrive.
func (r *LocalSocket) SetDeadline(t time.Time) {
	r.deadline.Set(t)
}

// Close prevents future calls to Read and interrupts any pending ones, causing
// them to return [net.ErrClosed]. Data received from the peer afterwards is
// discarded (but still acked, so the peer doesn't block). It never blocks and
// will never fail.
//
// It is simlar to a TCP shutdown(SHUT_RD).
func (r *LocalSocket) Close() error {
	r.closer.Close(nil)

	// discard any buffered data, acking it so the peer doesn't block waiting
	// for it to be read (this must not be done while holding the closer lock
	// since Read calls IsClosed while holding mu)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.len != 0 && !r.eof {
		r.ack(r.len)
	}
	r.buf = nil
	r.len = 0
	r.off = 0

	return nil
}

// ack acks n bytes of data from the peer which have been consumed or discarded.
// If not using delayed acks, it must be called exactly once per packet. It
// never blocks.
func (r *LocalSocket) ack(n int) {
	if r.DelayedAck == 0 {
		r.SendAsync(A_OKAY, r.Local, r.Remote, nil)
	} else {
		r.SendAsync(A_OKAY, r.Local, r.Remote, binary.LittleEndian.AppendUint32(nil, uint32(n)))
	}
}

// RemoteSocket is a stream which writes to the aproto client (i.e., sends
// A_WRTE/A_CLSE packets and receives A_OKAY onces). It is safe for concurrent
// use.
//
// Write releases the socket's mutex while sending, and Close sends with
// SendAsync, so Handle never blocks on the underlying connection. Concurrent
// writes may interleave at packet boundaries.
//
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/sockets.cpp;drc=bef3d190db435c27fa76b9ed1b8d732de769ee1b
// https://cs.android.com/android/platform/superproject/main/+/main:packages/modules/adb/docs/dev/asocket.md;drc=2cbf5915385eb975e1cb07eb4605cd9a4f56f3c7
type RemoteSocket struct {
	Local  uint32
	Remote uint32

	MaxPayload uint32                                                                                 // required
	DelayedAck uint32                                                                                 // required, zero if delayed ack disabled
	Send       func(cmd Command, arg0 uint32, arg1 uint32, data []byte, cancel <-chan struct{}) error // required, see [Session.Send]
	SendAsync  func(cmd Command, arg0 uint32, arg1 uint32, data []byte)                               // required, see [Session.SendAsync]

	deadline deadline
	closer   closer

	mu         sync.Mutex
	notify     chan struct{}
	asb        int64 // available send bytes (note: the initial window is unsigned, but acks are signed)
	pkt        int
	peerClosed bool
	sending    int  // number of writes which are being sent
	closeSent  bool // whether the A_CLSE has been queued
}

var _ io.WriteCloser = (*RemoteSocket)(nil)

func (w *RemoteSocket) initLocked() {
	if w.Local == 0 || w.Remote == 0 || w.MaxPayload == 0 || w.Send == nil || w.SendAsync == nil {
		panic("remote socket missing required fields")
	}
	if w.notify == nil {
		w.notify = make(chan struct{}, 1)
		if w.DelayedAck != 0 {
			w.asb = int64(w.DelayedAck)
		} else {
			w.pkt = 1
		}
	}
}

// Handle handles a packet. It does not keep references to the packet payload
// after returning. It must not be called concurrently (if you are trying to,
// you are doing something wrong since an Conn's Read can't be used concurrently
// either).
//
// An A_CLSE packet from the peer fails pending and future writes with
// [io.ErrClosedPipe] since the peer will never ack them (an A_CLSE closes both
// directions of the stream).
func (w *RemoteSocket) Handle(pkt Packet) {
	if pkt.Command != A_OKAY && pkt.Command != A_CLSE {
		return
	}
	if w.Local != pkt.Arg1 || !(w.Remote == pkt.Arg0 || (pkt.Command == A_CLSE && pkt.Arg0 == 0)) {
		return // note: adb accepts legacy CLSE(0, remote-id) as a normal close for backwards compat
	}

	if pkt.Command == A_CLSE {
		w.mu.Lock()
		defer w.mu.Unlock()

		w.initLocked()

		w.peerClosed = true
		w.wakeLocked()
		return
	}

	var acked int32
	if len(pkt.Payload) != 0 {
		if len(pkt.Payload) != 4 {
			return
		}
		acked = int32(binary.LittleEndian.Uint32(pkt.Payload)) // yes, it can be negative for backpressure (it isn't currently used, but it can be)
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	w.initLocked()

	if w.DelayedAck != 0 {
		w.asb += int64(acked)
		if w.asb <= 0 {
			return
		}
	} else {
		w.pkt++
		if w.pkt <= 0 {
			return
		}
	}
	w.wakeLocked()
}

// wakeLocked wakes up a writer waiting for the peer, if any. Since it only
// wakes up one of them, a writer which is woken up must call it again if there
// is still something for the other ones to do (i.e., there is still room to
// write more, or the peer closed the stream).
func (w *RemoteSocket) wakeLocked() {
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

// Write writes data to the stream, blocking until it has been acked by the peer
// (as required for flow control) and written to the underlying connection. It
// returns the number of bytes written to the stream. If err is nil, n ==
// len(b).
func (w *RemoteSocket) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.initLocked()

	if w.closer.IsClosed() {
		return 0, net.ErrClosed
	}

	var total int
	for len(b) != 0 {
		for {
			if w.closer.IsClosed() {
				return total, net.ErrClosed // don't send anything after the CLSE
			}
			if w.peerClosed {
				w.wakeLocked() // so the other writers see it too
				return total, io.ErrClosedPipe
			}
			if w.DelayedAck != 0 {
				if w.asb > 0 {
					break
				}
			} else {
				if w.pkt > 0 {
					break
				}
			}
			w.mu.Unlock()
			select {
			case <-w.deadline.Done():
				w.mu.Lock()
				if w.closer.IsClosed() {
					return total, net.ErrClosed // Close expires the deadline
				}
				return total, os.ErrDeadlineExceeded
			case <-w.closer.Closed():
				w.mu.Lock()
				return total, net.ErrClosed
			case <-w.notify:
			}
			w.mu.Lock()
		}

		// send one packet at a time, even if the peer allows more, so we don't
		// hold up packets for other streams (including their acks), and so the
		// deadline and the session's write timeout apply to a single packet
		// rather than up to the entire delayed ack window
		n := min(len(b), int(w.MaxPayload))
		if w.DelayedAck != 0 {
			n = int(min(int64(n), w.asb))
		}

		// reserve the buffer, then send without holding the mutex so Handle
		// (i.e., the session's read loop) can still deliver acks while we're
		// blocked on the underlying connection
		if w.DelayedAck != 0 {
			w.asb -= int64(n)
			if w.asb > 0 {
				w.wakeLocked() // there's still room for the other writers
			}
		} else {
			w.pkt--
			if w.pkt > 0 {
				w.wakeLocked()
			}
		}
		w.sending++
		w.mu.Unlock()
		err := w.Send(A_WRTE, w.Local, w.Remote, b[:n], w.deadline.Done())
		w.mu.Lock()
		w.sending--
		w.closeLocked() // if it was closed while we were sending
		if err != nil {
			if errors.Is(err, ErrSendCancelled) {
				// it wasn't sent, so give the credit back
				if w.DelayedAck != 0 {
					w.asb += int64(n)
				} else {
					w.pkt++
				}
				w.wakeLocked()
				if w.closer.IsClosed() {
					return total, net.ErrClosed // Close expires the deadline
				}
				return total, os.ErrDeadlineExceeded
			}
			return total, fmt.Errorf("failed to write data: %w", err)
		}
		b = b[n:]

		total += n
	}

	return total, nil
}

// Close closes the stream. This preempts any writes which have not started
// being written to the underlying connection yet (including ones which are
// waiting to be) and causes them to return [net.ErrClosed]. The A_CLSE is
// queued after any data which has already been written or is currently being
// written, and it returns without waiting for it to be sent. It causes the peer
// to detect an EOF, after which the peer will send an A_CLSE back to close our
// local socket. It will never fail.
//
// It is simlar to a TCP shutdown(SHUT_WR).
func (w *RemoteSocket) Close() error {
	// note: the A_CLSE isn't sent from the closer callback since Write checks
	// the closer while holding the mutex
	w.closer.Close(nil)

	// interrupt writes which are queued, but haven't started being written yet
	// (they are cancelled by the deadline, which stays expired even if it's set
	// again, so a write which was about to be queued sees it too)
	w.deadline.Expire()

	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeLocked()
	return nil
}

// closeLocked queues the A_CLSE if the socket has been closed and there aren't
// any writes being sent (since they release the mutex while sending, the A_WRTE
// might not be queued yet, and nothing can be sent after the A_CLSE). If there
// are, the last one to finish calls this again.
func (w *RemoteSocket) closeLocked() {
	if w.closeSent || w.sending != 0 || !w.closer.IsClosed() {
		return
	}
	w.closeSent = true

	// note: since this is queued rather than written synchronously, it will be
	// dropped if the session is kicked before the writer gets to it (e.g., if
	// the transport is closed right after the last stream is), but that's
	// harmless since the peer closes all of the connection's streams when it
	// disconnects anyway (use Session.Flush before kicking if it matters)
	w.SendAsync(A_CLSE, w.Local, w.Remote, nil)
}

// SetDeadline sets the deadline for future and pending Write calls. Even if
// write times out, it may return n > 0, indicating that some of the data was
// successfully written. A zero value for t means Write will not time out.
//
// The deadline covers waiting for the peer to ack the previous data to make
// room, and waiting for the packet to start being written to the underlying
// connection, but not the write itself once it has started.
func (w *RemoteSocket) SetDeadline(t time.Time) {
	w.deadline.Set(t)
}

// LocalServiceSocket runs the loop connecting a local service socket to a
// socket pair, then closes both sockets.
func LocalServiceSocket(ls *LocalSocket, rs *RemoteSocket, lss io.ReadWriteCloser) error {
	var (
		readCh     = make(chan error, 1)
		writeCh    = make(chan error, 1)
		lssCloseCh = make(chan error, 1)
		lsCloseCh  = make(chan error, 1)
		rsCloseCh  = make(chan error, 1)
	)
	go func() {
		defer func() {
			// this doesn't do anything unless the user is doing weird stuff,
			// but let's just call it for completeness
			err := ls.Close()
			if err != nil {
				err = fmt.Errorf("close local socket: %w", err)
			}
			lsCloseCh <- err
		}()
		defer func() {
			// the client told us to go away, so tell our local service to go
			// away as well
			err := lss.Close()
			if err != nil {
				err = fmt.Errorf("close local service socket: %w", err)
			}
			lssCloseCh <- err
		}()
		b := make([]byte, ls.MaxPayload) // note: not the delayed ack window, which is way bigger than necessary
		for {
			nr, err := ls.Read(b)
			if err == io.EOF {
				// we received a CLSE from the client since they want us to go
				// away or we closed RS and they finished reading it
				readCh <- nil
				return
			}
			if err != nil {
				readCh <- fmt.Errorf("read local socket: %w", err)
				return
			}
			nw, err := lss.Write(b[:nr])
			if err != nil {
				readCh <- fmt.Errorf("write local service socket: %w", err)
				return
			}
			if nr != nw {
				readCh <- fmt.Errorf("write local service socket: %w", io.ErrShortWrite)
				return
			}
		}
	}()
	go func() {
		defer func() {
			// tell the client we have no more data for it, so it will finish
			// reading, then send us a CLSE (which will make the LS EOF once we
			// finish reading it)
			err := rs.Close()
			if err != nil {
				err = fmt.Errorf("close remote socket: %w", err)
			}
			rsCloseCh <- err
		}()
		b := make([]byte, rs.MaxPayload) // note: not the delayed ack window, which is way bigger than necessary
		for {
			nr, err := lss.Read(b)
			if err == io.EOF {
				writeCh <- nil
				return
			}
			if err != nil {
				writeCh <- fmt.Errorf("read local service socket: %w", err)
				return
			}
			nw, err := rs.Write(b[:nr])
			if err != nil {
				writeCh <- fmt.Errorf("write remote socket: %w", err)
				return
			}
			if nr != nw {
				writeCh <- fmt.Errorf("write remote socket: %w", io.ErrShortWrite)
				return
			}
		}
	}()
	var (
		readErr     = <-readCh
		writeErr    = <-writeCh
		lssCloseErr = <-lssCloseCh
		lsCloseErr  = <-lsCloseCh
		rsCloseErr  = <-rsCloseCh
	)
	return errors.Join(readErr, writeErr, rsCloseErr, lsCloseErr, lssCloseErr)
}

// deadline implements stuff needed for deadlines on connection implementations.
// It is safe for concurrent use.
type deadline struct {
	mu      sync.Mutex
	timer   *time.Timer   // pending timer, if any
	seq     uint64        // incremented every time the deadline is set (so a late timer does nothing)
	notify  chan struct{} // closed when the deadline elapses (nil until first use)
	elapsed bool
	expired bool // if true, it stays elapsed (see Expire)
}

// Done returns a channel which is closed when the deadline is exceeded.
func (d *deadline) Done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.notify == nil {
		d.notify = make(chan struct{})
	}
	return d.notify
}

// Set sets the deadline to t. If t is in the past, the deadline is immediate.
// If t iz zero, the deadline is disabled.
func (d *deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.IsZero() {
		d.setLocked(-1)
	} else {
		d.setLocked(max(0, time.Until(t)))
	}
}

// SetTimeout sets the deadline to occur after t. If t is negative, the deadline
// is disabled.
func (d *deadline) SetTimeout(t time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setLocked(t)
}

// Expire makes the deadline elapse immediately and permanently (i.e., setting
// it again does nothing).
func (d *deadline) Expire() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setLocked(0)
	d.expired = true
}

// setLocked sets the deadline to t. If t is negative, there is no deadline. The
// mutex must be held while calling this.
func (d *deadline) setLocked(t time.Duration) {
	if d.expired {
		return
	}

	// invalidate the pending timer, if any (if it has already fired but hasn't
	// acquired the mutex yet, it will see the new generation and do nothing)
	d.seq++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}

	// if the old deadline elapsed, start a new channel (the old one stays
	// closed for anyone still holding it)
	if d.notify == nil || d.elapsed {
		d.notify = make(chan struct{})
		d.elapsed = false
	}

	switch {
	case t < 0:
		// no deadline
	case t == 0:
		d.elapsed = true
		close(d.notify)
	default:
		seq := d.seq
		// AfterFunc is cheap since Go 1.23
		d.timer = time.AfterFunc(t, func() {
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.seq != seq {
				return
			}
			d.timer = nil
			d.elapsed = true
			close(d.notify)
		})
	}
}

// closer implements stuff needed for closing connection implementations.
type closer struct {
	mu  sync.Mutex
	ch  atomic.Value
	ok  atomic.Bool
	err error
}

// IsClosed returns true if Close has been called.
func (c *closer) IsClosed() bool {
	if c.ok.Load() {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ok.Load()
}

// Close calls fn if it hasn't already been called, then saves and returns the
// error.
func (c *closer) Close(fn func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok.Load() {
		return c.err // this isn't racy since we hold the mutex
	}
	x := c.ch.Load()
	if x == nil {
		x = make(chan struct{})
		c.ch.Store(x)
	}
	c.ok.Store(true)
	close(x.(chan struct{}))
	if fn != nil {
		c.err = fn()
	}
	return c.err
}

// Closed returns a channel which is closed when Close is called (just before
// the actual close logic is executed).
func (c *closer) Closed() <-chan struct{} {
	x := c.ch.Load()
	if x != nil { // fast path (this is only safe since we only ever set ch once)
		return x.(chan struct{})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	x = c.ch.Load()
	if x == nil { // check again (we could have missed it before the mutex)
		x = make(chan struct{})
		c.ch.Store(x)
	}
	return x.(chan struct{})
}
