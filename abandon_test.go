package ldapserver

import (
	"net"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Abandon must never block, however many times it is called and whether or
// not a handler reads Done, and the signal must still reach a late reader.
func TestMessageAbandon_RepeatedCallsDoNotBlock(t *testing.T) {
	m := &Message{Done: make(chan bool, 2)}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10; i++ {
			m.Abandon()
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Abandon() blocked with no reader on Done")
	}

	select {
	case <-m.Done:
	default:
		t.Fatal("abandon signal was not delivered")
	}
}

// A client repeating Abandon and Cancel requests for an operation whose
// handler does not read Done must not leak request processors: the connection
// has to close and Server.Stop() has to return (GHSA-mp2q-h5mx-f77x).
func TestE2E_RepeatedAbandonAndCancelDoNotHangStop(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})

	server := NewServer()
	routes := NewRouteMux()
	// A handler that never looks at m.Done.
	routes.Search(func(w ResponseWriter, m *Message) {
		close(started)
		<-release
		w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
	})
	server.Handle(routes)
	server.Listener = ln
	go server.serve()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()

	sendRaw := func(messageID int, appPacket *ber.Packet) {
		env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Message")
		env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
		env.AppendChild(appPacket)
		rawConn.Write(env.Bytes())
	}

	// Search (messageID=1), blocks server-side until release is closed.
	searchReq := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 3, nil, "SearchRequest")
	searchReq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "dc=example", "baseObject"))
	searchReq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, "scope"))
	searchReq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "derefAliases"))
	searchReq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "sizeLimit"))
	searchReq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "timeLimit"))
	searchReq.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, "typesOnly"))
	searchReq.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, "objectclass", "present"))
	searchReq.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes"))
	sendRaw(1, searchReq)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("search handler did not start")
	}

	// More Abandon and Cancel requests than the Done buffer can hold.
	const repeats = 5
	msgID := 2
	for i := 0; i < repeats; i++ {
		sendRaw(msgID, ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, 16, 1, "AbandonRequest"))
		msgID++
	}
	for i := 0; i < repeats; i++ {
		extReq := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "ExtendedRequest")
		extReq.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "1.3.6.1.1.8", "requestName"))
		extReq.AppendChild(buildCancelValue(1))
		sendRaw(msgID, extReq)
		msgID++
	}

	// Every Cancel must be answered: none may be stuck in Abandon().
	rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// AbandonRequests are never answered, so only Cancel responses come back.
	for i := 0; i < repeats; i++ {
		pkt, err := ber.ReadPacket(rawConn)
		if err != nil {
			t.Errorf("read cancel response %d of %d: %v", i+1, repeats, err)
			break
		}
		if len(pkt.Children) < 2 || pkt.Children[1].Tag != 24 {
			t.Errorf("response %d: expected an ExtendedResponse", i+1)
		}
	}

	close(release)
	rawConn.Close()

	stopped := make(chan struct{})
	go func() {
		server.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Stop() did not return: a request processor is stuck")
	}
}

// An AbandonRequest that no route handles must not be answered, whether or
// not its target exists (RFC 4511 section 4.11).
func TestE2E_UnroutedAbandonGetsNoResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	server := NewServer()
	routes := NewRouteMux()
	routes.NotFound(func(w ResponseWriter, m *Message) {
		w.Write(NewResponse(LDAPResultUnwillingToPerform))
	})
	server.Handle(routes)
	server.Listener = ln
	go server.serve()
	defer server.Stop()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()

	sendRaw := func(messageID int, appPacket *ber.Packet) {
		env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Message")
		env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "messageID"))
		env.AppendChild(appPacket)
		rawConn.Write(env.Bytes())
	}

	// Abandon an operation that does not exist (messageID=1).
	sendRaw(1, ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, 16, 9999, "AbandonRequest"))

	// Give a wrongly sent response the time to be written first.
	time.Sleep(100 * time.Millisecond)

	// Cancel of an unknown operation (messageID=2): always answered.
	extReq := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "ExtendedRequest")
	extReq.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "1.3.6.1.1.8", "requestName"))
	extReq.AppendChild(buildCancelValue(9999))
	sendRaw(2, extReq)

	rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	pkt, err := ber.ReadPacket(rawConn)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if len(pkt.Children) < 2 {
		t.Fatalf("expected at least 2 children, got %d", len(pkt.Children))
	}
	if msgID := pkt.Children[0].Value.(int64); msgID != 2 {
		t.Fatalf("first response is for messageID %d: the AbandonRequest was answered", msgID)
	}
}
