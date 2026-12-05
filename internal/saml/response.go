package saml

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ResponseParams は IdP が発行するアサーションの中身です。
type ResponseParams struct {
	Issuer       string            // IdP の entityID
	Audience     string            // 宛先 SP の entityID（他の SP では使えないようにする）
	ACSURL       string            // 送り先 SP の URL
	InResponseTo string            // 元になった AuthnRequest の ID
	NameID       string            // ログインした利用者の識別子
	Attributes   map[string]string // メールアドレスなどの追加情報
	Now          time.Time
	Validity     time.Duration // アサーションの有効期間（数分が普通）
}

// BuildSignedResponse は署名つきアサーションを入れた SAML Response を作ります。
//
// 署名の手順（XML 署名 / enveloped signature）:
//  1. 署名を入れる前のアサーションの SHA-256 ダイジェストを取る
//  2. そのダイジェストを書いた SignedInfo を作る
//  3. SignedInfo を IdP の秘密鍵で RSA-SHA256 署名する
//  4. Signature 要素をアサーションの中（Issuer の直後）に差し込む
func BuildSignedResponse(p ResponseParams, key *rsa.PrivateKey, certDER []byte) ([]byte, error) {
	assertionID := NewID()

	digest := sha256.Sum256([]byte(assertionXML(p, assertionID, "")))

	signedInfo := fmt.Sprintf(
		`<ds:SignedInfo xmlns:ds="%s"><ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="%s"></ds:SignatureMethod><ds:Reference URI="#%s"><ds:Transforms><ds:Transform Algorithm="%s"></ds:Transform><ds:Transform Algorithm="%s"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="%s"></ds:DigestMethod><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		nsDSig, algExcC14N, algRSASHA256, assertionID, algEnveloped, algExcC14N, algSHA256,
		base64.StdEncoding.EncodeToString(digest[:]))

	hashed := sha256.Sum256([]byte(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("署名に失敗: %w", err)
	}

	signature := fmt.Sprintf(
		`<ds:Signature xmlns:ds="%s">%s<ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`,
		nsDSig, signedInfo, base64.StdEncoding.EncodeToString(sig), base64.StdEncoding.EncodeToString(certDER))

	response := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="%s" Destination="%s" ID="%s" InResponseTo="%s" IssueInstant="%s" Version="2.0"><saml:Issuer xmlns:saml="%s">%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"></samlp:StatusCode></samlp:Status>%s</samlp:Response>`,
		nsProtocol, escAttr(p.ACSURL), NewID(), escAttr(p.InResponseTo), formatTime(p.Now),
		nsAssertion, escText(p.Issuer), statusSuccess, assertionXML(p, assertionID, signature))
	return []byte(response), nil
}

// assertionXML はアサーションを正規形（属性はアルファベット順、空要素も開始・終了タグで書く）で出力します。
// signature が空なら署名なし（ダイジェスト計算用）、あれば Issuer の直後に差し込みます。
func assertionXML(p ResponseParams, id, signature string) string {
	now := formatTime(p.Now)
	expires := formatTime(p.Now.Add(p.Validity))

	var b strings.Builder
	fmt.Fprintf(&b, `<saml:Assertion xmlns:saml="%s" ID="%s" IssueInstant="%s" Version="2.0">`, nsAssertion, id, now)
	fmt.Fprintf(&b, `<saml:Issuer>%s</saml:Issuer>`, escText(p.Issuer))
	b.WriteString(signature)
	// Subject: 誰についての証明か。bearer = 「これを持ってきた人が本人」
	fmt.Fprintf(&b, `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">%s</saml:NameID>`, escText(p.NameID))
	fmt.Fprintf(&b, `<saml:SubjectConfirmation Method="%s"><saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>`,
		methodBearer, escAttr(p.InResponseTo), expires, escAttr(p.ACSURL))
	// Conditions: いつまで・どの SP 向けに有効か
	fmt.Fprintf(&b, `<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`,
		now, expires, escText(p.Audience))
	// AuthnStatement: いつ・どうやって認証したか
	fmt.Fprintf(&b, `<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`, now)
	if len(p.Attributes) > 0 {
		names := make([]string, 0, len(p.Attributes))
		for n := range p.Attributes {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString(`<saml:AttributeStatement>`)
		for _, n := range names {
			fmt.Fprintf(&b, `<saml:Attribute Name="%s"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>`, escAttr(n), escText(p.Attributes[n]))
		}
		b.WriteString(`</saml:AttributeStatement>`)
	}
	b.WriteString(`</saml:Assertion>`)
	return b.String()
}
