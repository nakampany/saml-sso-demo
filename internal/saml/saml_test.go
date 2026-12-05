package saml

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	idpID = "http://idp.example/metadata"
	spID  = "http://sp.example/saml/metadata"
	acs   = "http://sp.example/saml/acs"
)

func TestAuthnRequestRoundTrip(t *testing.T) {
	req := AuthnRequest{ID: NewID(), Issuer: spID, Destination: "http://idp.example/sso", ACSURL: acs, IssueInstant: time.Now()}
	redirect, err := req.RedirectURL("/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	if u.Query().Get("RelayState") != "/dashboard" {
		t.Errorf("RelayState が載っていない: %s", redirect)
	}
	got, err := ParseAuthnRequest(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != req.ID || got.Issuer != spID || got.ACSURL != acs {
		t.Errorf("復元結果が違う: %+v", got)
	}
}

func TestVerifyResponse(t *testing.T) {
	key, cert, err := GenerateKeyPair("test idp")
	if err != nil {
		t.Fatal(err)
	}
	_, otherCert, err := GenerateKeyPair("attacker")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	params := ResponseParams{
		Issuer: idpID, Audience: spID, ACSURL: acs, InResponseTo: "_req1",
		NameID: "alice", Attributes: map[string]string{"email": "alice@example.com", "note": `a<b & "c"`},
		Now: now, Validity: 5 * time.Minute,
	}
	valid, err := BuildSignedResponse(params, key, cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	exp := Expectation{IDPIssuer: idpID, IDPCert: cert, SPEntityID: spID, ACSURL: acs, Now: now.Add(time.Minute), Skew: 30 * time.Second}

	t.Run("正しい Response は通る", func(t *testing.T) {
		id, err := VerifyResponse(valid, exp)
		if err != nil {
			t.Fatal(err)
		}
		if id.NameID != "alice" || id.InResponseTo != "_req1" || id.Attributes["email"] != "alice@example.com" || id.Attributes["note"] != `a<b & "c"` {
			t.Errorf("取り出した内容が違う: %+v", id)
		}
	})

	// アサーションをもう 1 つ作り、署名ラッピング攻撃の材料にする
	forgedParams := params
	forgedParams.NameID = "admin"
	forged := assertionXML(forgedParams, "_forged", "")

	reject := map[string]struct {
		xml []byte
		exp func(Expectation) Expectation
	}{
		"NameID を書き換えた":  {xml: bytes.Replace(valid, []byte(">alice</saml:NameID>"), []byte(">admin</saml:NameID>"), 1)},
		"有効期限を延ばした":      {xml: bytes.ReplaceAll(valid, []byte("2026-12-05T09:05:00Z"), []byte("2036-12-05T09:05:00Z"))},
		"別の鍵の証明書で検証":     {xml: valid, exp: func(e Expectation) Expectation { e.IDPCert = otherCert; return e }},
		"期限切れ":           {xml: valid, exp: func(e Expectation) Expectation { e.Now = now.Add(10 * time.Minute); return e }},
		"まだ有効でない":        {xml: valid, exp: func(e Expectation) Expectation { e.Now = now.Add(-10 * time.Minute); return e }},
		"別の SP 向け":       {xml: valid, exp: func(e Expectation) Expectation { e.SPEntityID = "http://other.example"; return e }},
		"別の ACS 向け":      {xml: valid, exp: func(e Expectation) Expectation { e.ACSURL = "http://other.example/acs"; return e }},
		"発行者が違う":         {xml: valid, exp: func(e Expectation) Expectation { e.IDPIssuer = "http://evil.example"; return e }},
		"署名を取り除いた":       {xml: stripSignature(t, valid)},
		"偽のアサーションを前に追加":  {xml: bytes.Replace(valid, []byte("<saml:Assertion "), []byte(forged+"<saml:Assertion "), 1)},
		"偽のアサーションを後ろに追加": {xml: bytes.Replace(valid, []byte("</samlp:Response>"), []byte(forged+"</samlp:Response>"), 1)},
		"DOCTYPE つき":     {xml: append([]byte(`<!DOCTYPE x [<!ENTITY a "b">]>`), valid...)},
		"失敗ステータス":        {xml: bytes.Replace(valid, []byte("status:Success"), []byte("status:Responder"), 1)},
		"XML ではない":       {xml: []byte("hello")},
	}
	for name, tc := range reject {
		t.Run(name+"と拒否される", func(t *testing.T) {
			if bytes.Equal(tc.xml, valid) && tc.exp == nil {
				t.Fatal("テストデータが元と同じ")
			}
			e := exp
			if tc.exp != nil {
				e = tc.exp(exp)
			}
			if id, err := VerifyResponse(tc.xml, e); err == nil {
				t.Errorf("拒否されるべきなのに通った: %+v", id)
			}
		})
	}
}

func stripSignature(t *testing.T, resp []byte) []byte {
	t.Helper()
	s := string(resp)
	i := strings.Index(s, "<ds:Signature ")
	j := strings.Index(s, "</ds:Signature>")
	if i < 0 || j < 0 {
		t.Fatal("署名が見つからない")
	}
	return []byte(s[:i] + s[j+len("</ds:Signature>"):])
}
