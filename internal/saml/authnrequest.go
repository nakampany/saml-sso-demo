package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"
)

// AuthnRequest は SP が IdP に送る「この人を認証してください」という依頼です。
type AuthnRequest struct {
	ID           string    // 依頼の番号。Response の InResponseTo と突き合わせる
	Issuer       string    // 依頼した SP の entityID
	Destination  string    // IdP の SSO エンドポイント
	ACSURL       string    // 結果を返してほしい SP の URL
	IssueInstant time.Time // 発行時刻
}

func (r AuthnRequest) xml() string {
	return fmt.Sprintf(
		`<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="%s"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		nsProtocol, nsAssertion, escAttr(r.ID), formatTime(r.IssueInstant),
		escAttr(r.Destination), escAttr(r.ACSURL), bindingPOST, escText(r.Issuer))
}

// RedirectURL は HTTP-Redirect バインディングの URL を組み立てます。
// XML → DEFLATE 圧縮 → Base64 → URL エンコード の順に変換し、SAMLRequest パラメータに載せます。
func (r AuthnRequest) RedirectURL(relayState string) (string, error) {
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write([]byte(r.xml())); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	u, err := url.Parse(r.Destination)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(buf.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

const maxRequestSize = 64 << 10 // 展開後 64KB まで（圧縮爆弾対策）

// ParseAuthnRequest は SAMLRequest パラメータの値（Base64 済み）を復元します。IdP 側で使います。
func ParseAuthnRequest(encoded string) (*AuthnRequest, error) {
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("SAMLRequest の Base64 が不正: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(compressed)), maxRequestSize+1))
	if err != nil {
		return nil, fmt.Errorf("SAMLRequest を展開できない: %w", err)
	}
	if len(raw) > maxRequestSize {
		return nil, errors.New("SAMLRequest が大きすぎる")
	}
	var x struct {
		XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
		ID           string   `xml:"ID,attr"`
		IssueInstant string   `xml:"IssueInstant,attr"`
		Destination  string   `xml:"Destination,attr"`
		ACSURL       string   `xml:"AssertionConsumerServiceURL,attr"`
		Issuer       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	}
	if err := xml.Unmarshal(raw, &x); err != nil {
		return nil, fmt.Errorf("AuthnRequest の XML が不正: %w", err)
	}
	if x.ID == "" || x.Issuer == "" {
		return nil, errors.New("AuthnRequest に ID か Issuer がない")
	}
	t, err := time.Parse(time.RFC3339, x.IssueInstant)
	if err != nil {
		return nil, fmt.Errorf("IssueInstant が不正: %w", err)
	}
	return &AuthnRequest{ID: x.ID, Issuer: x.Issuer, Destination: x.Destination, ACSURL: x.ACSURL, IssueInstant: t}, nil
}
