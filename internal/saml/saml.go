// Package saml は SAML 2.0 の Web ブラウザ SSO を、学習用に標準ライブラリだけで実装したものです。
//
// 対応している範囲:
//   - SP → IdP: AuthnRequest（HTTP-Redirect バインディング）
//   - IdP → SP: 署名つきアサーションを入れた Response（HTTP-POST バインディング）
//
// 注意: XML 署名の正規化（Exclusive C14N）は実装していません。
// IdP 側が最初から正規形の XML を出力し、SP 側は受け取ったバイト列をそのまま検証します。
// そのためこのパッケージ同士でしか通信できません（Okta や Entra ID とはつながりません）。
package saml

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"

	algExcC14N   = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algSHA256    = "http://www.w3.org/2001/04/xmlenc#sha256"
	algEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

	statusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	bindingPOST   = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	methodBearer  = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

	timeFormat = "2006-01-02T15:04:05Z"
)

// NewID は SAML の ID 属性に使うランダムな値を返します（先頭は数字にできないので "_" を付ける）。
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // 乱数が取れない環境では続行しない
	}
	return "_" + hex.EncodeToString(b)
}

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
)

// 正規形（C14N）と同じ規則でエスケープする。
func escText(s string) string { return textEscaper.Replace(s) }
func escAttr(s string) string { return attrEscaper.Replace(s) }
