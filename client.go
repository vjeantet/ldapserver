package ldapserver

import (
	"bufio"
	"fmt"
	"net"
	"runtime/debug"
	"sync"
	"time"

	ldap "github.com/vjeantet/goldap/message"
)

// response is a message for the writer goroutine. request is the request it
// answers, or nil for an unsolicited notification.
type response struct {
	message *ldap.LDAPMessage
	request *Message
}

type client struct {
	Numero        int
	srv           *Server
	rwc           net.Conn
	br            *bufio.Reader
	bw            *bufio.Writer
	chanOut       chan response
	wg            sync.WaitGroup
	closing       chan bool
	shutdownDone  chan struct{}
	requestList   map[int]*Message
	pending       int        // requests whose client still expects a response
	mutex         sync.Mutex // guards requestList, pending and Message.pending
	writeDone     chan bool
	rawData       []byte
	data          any
	handler       Handler
	hasOwnHandler bool
	// connMutex guards rwc, br and bw. SetConn replaces them while the writer
	// goroutine uses bw and other goroutines read rwc through GetConn. The
	// goroutine that reads from the connection is the one that runs SetConn,
	// so it may use them without the lock.
	connMutex sync.RWMutex
}

func (c *client) GetConn() net.Conn {
	c.connMutex.RLock()
	defer c.connMutex.RUnlock()
	return c.rwc
}

func (c *client) GetRaw() []byte {
	return c.rawData
}

// GetData returns the custom data associated with this client connection.
func (c *client) GetData() any {
	return c.data
}

// SetData associates arbitrary custom data with this client connection.
// This can be used by handlers to store per-connection state such as
// authentication results or session information.
func (c *client) SetData(data any) {
	c.data = data
}

// SetConn replaces the connection of the client, typically by a TLS
// connection once the handshake of a StartTLS request is done. It must be
// called from the handler of the StartTLS request, which the server runs on
// the goroutine that reads from the connection.
//
// The server refuses a StartTLS request while the client expects responses to
// other requests, but the last of them may still be on its way out. SetConn
// waits for a response that is being written, which without a WriteTimeout can
// take as long as the client takes to read it. Responses written after it
// returns go to the new connection.
func (c *client) SetConn(conn net.Conn) {
	c.connMutex.Lock()
	defer c.connMutex.Unlock()
	c.rwc = conn
	c.br = bufio.NewReader(c.rwc)
	c.bw = bufio.NewWriter(c.rwc)
}

func (c *client) GetMessageByID(messageID int) (*Message, bool) {
	c.mutex.Lock()
	requestToAbandon, ok := c.requestList[messageID]
	c.mutex.Unlock()
	if ok {
		return requestToAbandon, true
	}
	return nil, false
}

func (c *client) Addr() net.Addr {
	return c.GetConn().RemoteAddr()
}

func (c *client) ReadPacket() (*messagePacket, error) {
	mP, err := readMessagePacket(c.br, c.srv.maxMessageSize())
	c.rawData = make([]byte, len(mP.bytes))
	copy(c.rawData, mP.bytes)
	return mP, err
}

func (c *client) callOnClose() {
	if c == nil || c.srv == nil || c.srv.OnClientClose == nil {
		return
	}

	defer func() {
		if r := recover(); r != nil {
			Logger.Printf("panic in OnClientClose for client [%d]: %v", c.Numero, r)
		}
	}()

	c.srv.OnClientClose(c.rwc, c.data)
}

func (c *client) serve() {
	defer c.close()
	// Handler panics are recovered in ProcessRequestMessage. This one
	// covers the rest of the connection goroutine (OnNewConnection,
	// the read loop): registered after close, it runs first, so the
	// connection still tears down.
	defer func() {
		if r := recover(); r != nil {
			c.reportPanic(r)
		}
	}()

	c.closing = make(chan bool)
	c.shutdownDone = make(chan struct{})

	// Create the ldap response queue to be writted to client (buffered to 20)
	// buffered to 20 means that If client is slow to handler responses, Server
	// Handlers will stop to send more respones
	c.chanOut = make(chan response)
	c.writeDone = make(chan bool)
	// for each message in c.chanOut send it to client
	go func() {
		for msg := range c.chanOut {
			c.writeMessage(msg)
		}
		close(c.writeDone)
	}()

	// Listen for server signal to shutdown
	go func() {
		defer close(c.shutdownDone)
		for {
			select {
			case <-c.srv.chDone: // server signals shutdown process
				r := NewExtendedResponse(LDAPResultUnwillingToPerform)
				r.SetDiagnosticMessage("server is about to stop")
				r.SetResponseName(NoticeOfDisconnection)

				m := ldap.NewLDAPMessageWithProtocolOp(r)

				c.chanOut <- response{message: m}
				c.GetConn().SetReadDeadline(time.Now().Add(time.Millisecond))
				return
			case <-c.closing:
				return
			}
		}
	}()

	if onc := c.srv.OnNewConnection; onc != nil {
		if err := onc(c.rwc); err != nil {
			Logger.Printf("Erreur OnNewConnection: %s", err)
			return
		}
	}

	c.requestList = make(map[int]*Message)

	for {

		if c.srv.ReadTimeout != 0 {
			c.rwc.SetReadDeadline(time.Now().Add(c.srv.ReadTimeout))
		}
		if c.srv.WriteTimeout != 0 {
			c.rwc.SetWriteDeadline(time.Now().Add(c.srv.WriteTimeout))
		}

		//Read client input as a ASN1/BER binary message
		messagePacket, err := c.ReadPacket()
		if err != nil {
			if opErr, ok := err.(*net.OpError); ok && opErr.Timeout() {
				Logger.Printf("Sorry client %d, i can not wait anymore (reading timeout) ! %s", c.Numero, err)
			} else {
				Logger.Printf("Error readMessagePacket: %s", err)
			}
			return
		}

		//Convert ASN1 binaryMessage to a ldap Message
		message, err := messagePacket.readMessage()

		if err != nil {
			Logger.Printf("Error reading Message (%d bytes) : %s%s", len(messagePacket.bytes), err.Error(), c.dump(messagePacket.bytes))
			continue
		}
		Logger.Printf("<<< %d - %s - %d bytes%s", c.Numero, message.ProtocolOpName(), len(messagePacket.bytes), c.dump(messagePacket.bytes))

		// TODO: Use a implementation to limit runnuning request by client
		// solution 1 : when the buffered output channel is full, send a busy
		// solution 2 : when 10 client requests (goroutines) are running, send a busy message
		// And when the limit is reached THEN send a BusyLdapMessage

		// When message is an UnbindRequest, stop serving
		if _, ok := message.ProtocolOp().(ldap.UnbindRequest); ok {
			return
		}

		// If client requests a startTls, do not handle it in a
		// goroutine, connection has to remain free until TLS is OK
		// @see RFC https://tools.ietf.org/html/rfc4511#section-4.14.1
		if req, ok := message.ProtocolOp().(ldap.ExtendedRequest); ok {
			if req.RequestName() == NoticeOfStartTLS {
				if c.hasPendingRequests() {
					c.refuseStartTLS(&message)
					continue
				}
				c.wg.Add(1)
				c.ProcessRequestMessage(c.newRequest(&message))
				continue
			}
		}

		// The client expects no response to a request it abandons.
		if req, ok := message.ProtocolOp().(ldap.AbandonRequest); ok {
			if target, ok := c.GetMessageByID(int(req)); ok {
				c.endPending(target)
			}
		}

		// TODO: go/non go routine choice should be done in the ProcessRequestMessage
		// not in the client.serve func
		// Register the request before its goroutine starts, so that a StartTLS
		// or Abandon request read next finds it.
		c.wg.Add(1)
		go c.ProcessRequestMessage(c.newRequest(&message))
	}

}

// reportPanic routes a recovered per-connection panic to the OnPanic
// hook, or to Logger when no hook is set. The hook is deliberately not
// guarded: a panic raised from it propagates and stops the process.
func (c *client) reportPanic(recovered any) {
	stack := debug.Stack()
	if c.srv != nil && c.srv.OnPanic != nil {
		c.srv.OnPanic(c.GetConn(), recovered, stack)
		return
	}
	addr := "unknown"
	if conn := c.GetConn(); conn != nil && conn.RemoteAddr() != nil {
		addr = conn.RemoteAddr().String()
	}
	Logger.Printf("ldapserver: recovered panic from %s: %v\n%s", addr, recovered, stack)
}

// close closes client,
// * stop reading from client
// * signals to all currently running request processor to stop
// * wait for all request processor to end
// * close client connection
// * signal to server that client shutdown is ok
func (c *client) close() {
	Logger.Printf("client %d close()", c.Numero)
	defer c.srv.wg.Done()

	close(c.closing)
	<-c.shutdownDone // wait for shutdown-listener goroutine to finish

	// stop reading from client
	c.rwc.SetReadDeadline(time.Now().Add(time.Millisecond))
	Logger.Printf("client %d close() - stop reading from client", c.Numero)

	// signals to all currently running request processor to stop
	c.mutex.Lock()
	for messageID, request := range c.requestList {
		Logger.Printf("Client %d close() - sent abandon signal to request[messageID = %d]", c.Numero, messageID)
		go request.Abandon()
	}
	c.mutex.Unlock()
	Logger.Printf("client %d close() - Abandon signal sent to processors", c.Numero)

	c.wg.Wait()      // wait for all current running request processor to end
	close(c.chanOut) // No more message will be sent to client, close chanOUT
	Logger.Printf("client [%d] request processors ended", c.Numero)

	<-c.writeDone // Wait for the last message sent to be written
	c.callOnClose()
	c.rwc.Close() // close client connection
	Logger.Printf("client [%d] connection closed", c.Numero)
}

// dump returns the hex form of a message for the log, or nothing unless the
// server opted in: message bytes can carry credentials.
func (c *client) dump(b []byte) string {
	if c.srv == nil || !c.srv.DumpMessages {
		return ""
	}
	return fmt.Sprintf(" - hex=%x", b)
}

func (c *client) writeMessage(r response) {
	m := r.message
	data, _ := m.Write()
	Logger.Printf(">>> %d - %s - %d bytes%s", c.Numero, m.ProtocolOpName(), len(data.Bytes()), c.dump(data.Bytes()))
	// Hold the connection until the message is flushed, so that SetConn
	// cannot replace it in the middle of a message.
	c.connMutex.RLock()
	defer c.connMutex.RUnlock()
	// Before the bytes leave: once the client has the final response, it may
	// request StartTLS even if the handler has not returned yet.
	if r.request != nil && isFinalResponse(m.ProtocolOp()) {
		c.endPending(r.request)
	}
	c.bw.Write(data.Bytes())
	c.bw.Flush()
}

// ResponseWriter interface is used by an LDAP handler to
// construct an LDAP response.
type ResponseWriter interface {
	// Write writes the LDAPResponse to the connection as part of an LDAP reply.
	Write(po ldap.ProtocolOp)
}

type responseWriterImpl struct {
	chanOut   chan response
	messageID int
	request   *Message
}

func (w responseWriterImpl) Write(po ldap.ProtocolOp) {
	m := ldap.NewLDAPMessageWithProtocolOp(po)
	m.SetMessageID(w.messageID)
	w.chanOut <- response{message: m, request: w.request}
}

func (w responseWriterImpl) writeWithControls(po ldap.ProtocolOp, controls ldap.Controls) {
	m := ldap.NewLDAPMessageWithProtocolOp(po)
	m.SetMessageID(w.messageID)
	m.SetControls(controls.Pointer())
	w.chanOut <- response{message: m, request: w.request}
}

// controlsWriter is an optional interface for ResponseWriter implementations
// that support attaching controls to an LDAP response message.
type controlsWriter interface {
	writeWithControls(po ldap.ProtocolOp, controls ldap.Controls)
}

// WriteWithControls writes an LDAP response with the given controls attached
// to the LDAPMessage envelope. If the ResponseWriter does not support controls,
// it falls back to w.Write(po).
func WriteWithControls(w ResponseWriter, po ldap.ProtocolOp, controls ...ldap.Control) {
	if cw, ok := w.(controlsWriter); ok {
		cw.writeWithControls(po, ldap.Controls(controls))
		return
	}
	w.Write(po)
}

// newRequest wraps a message read from the client and registers it.
func (c *client) newRequest(message *ldap.LDAPMessage) *Message {
	m := &Message{
		LDAPMessage: message,
		Done:        make(chan bool, 2),
		Client:      c,
	}
	c.registerRequest(m)

	// An AbandonRequest has no response.
	if _, ok := message.ProtocolOp().(ldap.AbandonRequest); !ok {
		c.mutex.Lock()
		m.pending = true
		c.pending++
		c.mutex.Unlock()
	}
	return m
}

// ProcessRequestMessage runs the handler of a request made by newRequest.
func (c *client) ProcessRequestMessage(m *Message) {
	defer c.wg.Done()
	// A panicking handler takes down its own connection only. Closing
	// rwc fails the pending read in serve(), which then runs close().
	// The request is answered by nothing: the handler may already have
	// written its final response, and the connection state is unknown.
	// This runs for the synchronous StartTLS path too.
	defer func() {
		if r := recover(); r != nil {
			c.reportPanic(r)
			c.GetConn().Close()
		}
	}()
	defer c.unregisterRequest(m)
	defer c.endPending(m)

	w := responseWriterImpl{
		chanOut:   c.chanOut,
		messageID: m.MessageID().Int(),
		request:   m,
	}

	if c.handler != nil {
		c.handler.ServeLDAP(w, m)
	} else {
		c.srv.Handler.ServeLDAP(w, m)
	}
}

func (c *client) registerRequest(m *Message) {
	c.mutex.Lock()
	c.requestList[m.MessageID().Int()] = m
	c.mutex.Unlock()
}

func (c *client) unregisterRequest(m *Message) {
	c.mutex.Lock()
	delete(c.requestList, m.MessageID().Int())
	c.mutex.Unlock()
}

// endPending records that the client expects no further response to m. Only
// the first call for a request counts.
func (c *client) endPending(m *Message) {
	c.mutex.Lock()
	if m.pending {
		m.pending = false
		c.pending--
	}
	c.mutex.Unlock()
}

func (c *client) hasPendingRequests() bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.pending > 0
}

// refuseStartTLS answers a StartTLS request sent while other requests are
// outstanding, which RFC 4511 section 4.14.1 forbids.
func (c *client) refuseStartTLS(message *ldap.LDAPMessage) {
	res := NewExtendedResponse(LDAPResultOperationsError)
	res.SetResponseName(NoticeOfStartTLS)
	res.SetDiagnosticMessage("StartTLS requested while other operations are outstanding")
	m := ldap.NewLDAPMessageWithProtocolOp(res)
	m.SetMessageID(message.MessageID().Int())
	c.chanOut <- response{message: m}
}

// isFinalResponse reports whether op completes the request it answers.
func isFinalResponse(op ldap.ProtocolOp) bool {
	switch op.(type) {
	case ldap.SearchResultEntry, ldap.SearchResultReference, ldap.IntermediateResponse:
		return false
	}
	return true
}
