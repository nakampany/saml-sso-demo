package saml

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Expectation は SP が「こういう Response だけ受け付ける」と決めている条件です。
type Expectation struct {
	IDPIssuer  string            // 信頼する IdP の entityID
	IDPCert    *x509.Certificate // 事前に登録しておいた IdP の証明書
	SPEntityID string            // 自分（SP）の entityID
	ACSURL     string            // 自分の受け取り URL
	Now        time.Time
	Skew       time.Duration // IdP との時計のずれの許容幅
}

// Identity は検証に通ったアサーションから取り出した利用者情報です。
type Identity struct {
	NameID       string
	Attributes   map[string]string
	InResponseTo string // 呼び出し側で「自分が出した依頼か」を必ず確認すること
	NotOnOrAfter time.Time
}

// VerifyResponse は IdP から届いた SAML Response を検証します。SP 側で使います。
//
// 確認すること:
//  1. アサーションがちょうど 1 つで、署名もちょうど 1 つ（署名ラッピング攻撃の対策）
//  2. 署名が「登録済みの」IdP 証明書で検証できる（Response 内の KeyInfo は信用しない）
//  3. 発行者・宛先・有効期限が期待どおり
//
// 利用者情報は、署名を検証したバイト列そのものからだけ読み取ります。
func VerifyResponse(responseXML []byte, exp Expectation) (*Identity, error) {
	var resp struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
		Status  struct {
			Code struct {
				Value string `xml:"Value,attr"`
			} `xml:"StatusCode"`
		} `xml:"Status"`
	}
	if err := xml.Unmarshal(responseXML, &resp); err != nil {
		return nil, fmt.Errorf("Response の XML が不正: %w", err)
	}
	if resp.Status.Code.Value != statusSuccess {
		return nil, fmt.Errorf("IdP が失敗を返した: %q", resp.Status.Code.Value)
	}

	// 1. アサーションを生のバイト列として切り出す
	assertions, err := findElements(responseXML, nsAssertion, "Assertion")
	if err != nil {
		return nil, err
	}
	if len(assertions) != 1 || assertions[0].depth != 1 {
		return nil, errors.New("Response 直下のアサーションがちょうど 1 つではない")
	}
	assertion := responseXML[assertions[0].start:assertions[0].end]

	sigs, err := findElements(assertion, nsDSig, "Signature")
	if err != nil {
		return nil, err
	}
	if len(sigs) != 1 || sigs[0].depth != 1 {
		return nil, errors.New("アサーション直下の署名がちょうど 1 つではない")
	}
	signature := assertion[sigs[0].start:sigs[0].end]
	// enveloped-signature 変換: 署名要素を取り除いたものがダイジェストの対象
	unsigned := append(append([]byte{}, assertion[:sigs[0].start]...), assertion[sigs[0].end:]...)

	infos, err := findElements(signature, nsDSig, "SignedInfo")
	if err != nil {
		return nil, err
	}
	if len(infos) != 1 || infos[0].depth != 1 {
		return nil, errors.New("SignedInfo がちょうど 1 つではない")
	}
	signedInfo := signature[infos[0].start:infos[0].end]

	// 2. 署名を検証する
	var sig struct {
		SignedInfo struct {
			C14N      algorithm `xml:"CanonicalizationMethod"`
			SigMethod algorithm `xml:"SignatureMethod"`
			Reference []struct {
				URI          string      `xml:"URI,attr"`
				Transforms   []algorithm `xml:"Transforms>Transform"`
				DigestMethod algorithm   `xml:"DigestMethod"`
				DigestValue  string      `xml:"DigestValue"`
			} `xml:"Reference"`
		} `xml:"SignedInfo"`
		SignatureValue string `xml:"SignatureValue"`
	}
	if err := xml.Unmarshal(signature, &sig); err != nil {
		return nil, fmt.Errorf("Signature の XML が不正: %w", err)
	}
	si := sig.SignedInfo
	// アルゴリズムは固定。相手の指定に合わせて弱いものを受け入れない
	if si.C14N.Algorithm != algExcC14N || si.SigMethod.Algorithm != algRSASHA256 {
		return nil, errors.New("対応していない署名アルゴリズム")
	}
	if len(si.Reference) != 1 {
		return nil, errors.New("Reference がちょうど 1 つではない")
	}
	ref := si.Reference[0]
	if ref.DigestMethod.Algorithm != algSHA256 {
		return nil, errors.New("対応していないダイジェストアルゴリズム")
	}
	for _, t := range ref.Transforms {
		if t.Algorithm != algEnveloped && t.Algorithm != algExcC14N {
			return nil, errors.New("対応していない変換")
		}
	}

	pub, ok := exp.IDPCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("IdP 証明書が RSA ではない")
	}
	sigValue, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureValue))
	if err != nil {
		return nil, fmt.Errorf("SignatureValue が不正: %w", err)
	}
	hashed := sha256.Sum256(signedInfo)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], sigValue); err != nil {
		return nil, errors.New("署名が IdP の証明書で検証できない")
	}
	wantDigest, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ref.DigestValue))
	if err != nil {
		return nil, fmt.Errorf("DigestValue が不正: %w", err)
	}
	gotDigest := sha256.Sum256(unsigned)
	if subtle.ConstantTimeCompare(gotDigest[:], wantDigest) != 1 {
		return nil, errors.New("アサーションが改ざんされている（ダイジェスト不一致）")
	}

	// 3. 中身を確認する。ここから先は署名で守られた unsigned だけを読む
	var a struct {
		XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
		ID      string   `xml:"ID,attr"`
		Issuer  string   `xml:"Issuer"`
		Subject struct {
			NameID       string `xml:"NameID"`
			Confirmation struct {
				Method string `xml:"Method,attr"`
				Data   struct {
					InResponseTo string `xml:"InResponseTo,attr"`
					NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
					Recipient    string `xml:"Recipient,attr"`
				} `xml:"SubjectConfirmationData"`
			} `xml:"SubjectConfirmation"`
		} `xml:"Subject"`
		Conditions struct {
			NotBefore    string   `xml:"NotBefore,attr"`
			NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
			Audiences    []string `xml:"AudienceRestriction>Audience"`
		} `xml:"Conditions"`
		Attributes []struct {
			Name   string   `xml:"Name,attr"`
			Values []string `xml:"AttributeValue"`
		} `xml:"AttributeStatement>Attribute"`
	}
	if err := xml.Unmarshal(unsigned, &a); err != nil {
		return nil, fmt.Errorf("Assertion の XML が不正: %w", err)
	}
	if a.ID == "" || ref.URI != "#"+a.ID {
		return nil, errors.New("署名がこのアサーションを指していない")
	}
	if a.Issuer != exp.IDPIssuer {
		return nil, fmt.Errorf("発行者が違う: %q", a.Issuer)
	}
	audienceOK := false
	for _, aud := range a.Conditions.Audiences {
		if aud == exp.SPEntityID {
			audienceOK = true
		}
	}
	if !audienceOK {
		return nil, errors.New("このアサーションは別の SP 向け")
	}
	conf := a.Subject.Confirmation
	if conf.Method != methodBearer || conf.Data.Recipient != exp.ACSURL {
		return nil, errors.New("送り先（Recipient）が違う")
	}
	notBefore, err := time.Parse(time.RFC3339, a.Conditions.NotBefore)
	if err != nil {
		return nil, fmt.Errorf("NotBefore が不正: %w", err)
	}
	notAfter, err := time.Parse(time.RFC3339, a.Conditions.NotOnOrAfter)
	if err != nil {
		return nil, fmt.Errorf("NotOnOrAfter が不正: %w", err)
	}
	confNotAfter, err := time.Parse(time.RFC3339, conf.Data.NotOnOrAfter)
	if err != nil {
		return nil, fmt.Errorf("SubjectConfirmationData の NotOnOrAfter が不正: %w", err)
	}
	if confNotAfter.Before(notAfter) {
		notAfter = confNotAfter
	}
	if exp.Now.Before(notBefore.Add(-exp.Skew)) {
		return nil, errors.New("アサーションはまだ有効になっていない")
	}
	if !exp.Now.Before(notAfter.Add(exp.Skew)) {
		return nil, errors.New("アサーションの有効期限が切れている")
	}
	if a.Subject.NameID == "" || conf.Data.InResponseTo == "" {
		return nil, errors.New("NameID か InResponseTo がない")
	}

	id := &Identity{
		NameID:       a.Subject.NameID,
		Attributes:   map[string]string{},
		InResponseTo: conf.Data.InResponseTo,
		NotOnOrAfter: notAfter,
	}
	for _, attr := range a.Attributes {
		if len(attr.Values) > 0 {
			id.Attributes[attr.Name] = attr.Values[0]
		}
	}
	return id, nil
}

type algorithm struct {
	Algorithm string `xml:"Algorithm,attr"`
}

// element は XML 文書の中での要素の位置（バイト範囲）と深さです。
type element struct {
	start, end int
	depth      int // ルート要素が 0
}

// findElements は指定した名前の要素をすべて探し、元のバイト列での位置を返します。
// 署名の検証は「届いたバイト列そのもの」に対して行うため、パース結果ではなく位置が必要です。
func findElements(data []byte, space, local string) ([]element, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	var stack []int
	var found []element
	for {
		offset := int(d.InputOffset())
		tok, err := d.Token()
		if err == io.EOF {
			return found, nil
		}
		if err != nil {
			return nil, fmt.Errorf("XML が不正: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errors.New("DOCTYPE などの宣言は受け付けない")
		case xml.StartElement:
			stack = append(stack, offset)
		case xml.EndElement:
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if t.Name.Space == space && t.Name.Local == local {
				found = append(found, element{start: start, end: int(d.InputOffset()), depth: len(stack)})
			}
		}
	}
}
