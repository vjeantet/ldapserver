package ldapserver

import (
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// A Bind handler that reads the password without checking the kind of bind
// must survive a SASL bind (GHSA-jr63-rp6j-vhvm). The fix is in goldap: this
// guards the version that go.mod requires.
func TestE2E_SaslBindOnSimpleBindHandler(t *testing.T) {
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Bind(func(w ResponseWriter, m *Message) {
			r := m.GetBindRequest()
			if r.AuthenticationSimple() == "" {
				w.Write(NewBindResponse(LDAPResultInvalidCredentials))
				return
			}
			w.Write(NewBindResponse(LDAPResultSuccess))
		})
	})

	conn.Write([]byte{
		0x30, 0x17, 0x02, 0x01, 0x01,
		0x60, 0x12, 0x02, 0x01, 0x03, 0x04, 0x04, 'c', 'n', '=', 'x',
		0xa3, 0x07, 0x04, 0x05, 'P', 'L', 'A', 'I', 'N',
	})
	expectResult(t, conn, 1, LDAPResultInvalidCredentials)
}

// Matching a Filter route builds the string of a filter sent by the client:
// its cost must stay linear (GHSA-xrgq-2jc5-vjgv, fixed in goldap).
func TestE2E_FilterRouteWithManySiblings(t *testing.T) {
	conn := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Search(func(w ResponseWriter, m *Message) {
			w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
		}).Filter("(cn=x)")
	})

	// 1 MiB of empty present filters took over a minute of CPU.
	and := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "and")
	for i := 0; i < 500000; i++ {
		and.Data.Write([]byte{0x87, 0x00})
	}
	req := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 3, nil, "SearchRequest")
	req.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "baseObject"))
	req.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, "scope"))
	req.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "derefAliases"))
	req.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "sizeLimit"))
	req.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "timeLimit"))
	req.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, "typesOnly"))
	req.AppendChild(and)
	req.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes"))

	conn.Write(rawMessage(1, req))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	expectResult(t, conn, 1, LDAPResultUnwillingToPerform)
}

// An extensible match filter usually leaves out dnAttributes. goldap failed
// to decode it, so the search was dropped and the client waited in vain.
func TestE2E_ExtensibleMatchFilter(t *testing.T) {
	const filter = "(userAccountControl:1.2.840.113556.1.4.803:=2)"
	raw := startTLSTestConn(t, func(routes *RouteMux) {
		routes.Search(func(w ResponseWriter, m *Message) {
			w.Write(NewSearchResultDoneResponse(LDAPResultSuccess))
		}).Filter(filter)
	})
	conn := goldap.NewConn(raw, false)
	conn.Start()
	defer conn.Close()
	conn.SetTimeout(2 * time.Second)

	_, err := conn.Search(goldap.NewSearchRequest("dc=x", goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases, 0, 0, false, filter, nil, nil))
	if err != nil {
		t.Fatalf("search: %v", err)
	}
}
