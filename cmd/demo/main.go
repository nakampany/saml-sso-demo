// IdP と SP 2 つを 1 つのコマンドでまとめて起動します。ローカルでの動作確認用です。
//
//	go run ./cmd/demo          # ふつうの SSO
//	go run ./cmd/demo -step    # IdP が発行した SAML Response を画面で確認してから SP に送る
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"

	"github.com/nakampany/saml-sso-demo/internal/idp"
	"github.com/nakampany/saml-sso-demo/internal/saml"
	"github.com/nakampany/saml-sso-demo/internal/sp"
)

const (
	idpURL  = "http://localhost:8081"
	mailURL = "http://localhost:8082"
	chatURL = "http://localhost:8083"
)

func main() {
	step := flag.Bool("step", false, "SAML Response を画面に表示し、ボタンを押すまで SP に送らない")
	flag.Parse()

	// 起動のたびに鍵を作り直す（ファイルには保存しない）
	key, cert, err := saml.GenerateKeyPair("saml-sso-demo idp")
	if err != nil {
		log.Fatal(err)
	}

	newSP := func(name, base string, links ...sp.Link) *sp.Server {
		return &sp.Server{
			Name: name, BaseURL: base,
			IDPEntityID: idpURL + "/metadata", IDPSSOURL: idpURL + "/sso", IDPCert: cert,
			Links: links,
		}
	}
	idpLink := sp.Link{Label: "IdP の状態を見る", URL: idpURL}
	mail := newSP("mail", mailURL, sp.Link{Label: "chat を開く", URL: chatURL}, idpLink)
	chat := newSP("chat", chatURL, sp.Link{Label: "mail を開く", URL: mailURL}, idpLink)

	idpServer := &idp.Server{
		EntityID: idpURL + "/metadata", Key: key, Cert: cert,
		SPs: map[string]idp.ServiceProvider{
			mail.EntityID(): {EntityID: mail.EntityID(), ACSURL: mail.ACSURL()},
			chat.EntityID(): {EntityID: chat.EntityID(), ACSURL: chat.ACSURL()},
		},
		Users: map[string]idp.User{
			"alice": {Name: "alice", Password: "password123", Email: "alice@example.com"},
			"bob":   {Name: "bob", Password: "password123", Email: "bob@example.com"},
		},
		LoginHint: "テスト用アカウント: alice または bob、パスワードは password123",
		StepMode:  *step,
	}

	errs := make(chan error, 3)
	serve := func(addr string, h http.Handler) {
		go func() { errs <- http.ListenAndServe(addr, h) }()
	}
	serve("localhost:8081", idpServer.Handler())
	serve("localhost:8082", mail.Handler())
	serve("localhost:8083", chat.Handler())

	fmt.Println("起動しました。ブラウザで開いてください。")
	fmt.Println("  mail（SP）: " + mailURL + "   ← ここから始める")
	fmt.Println("  chat（SP）: " + chatURL)
	fmt.Println("  IdP       : " + idpURL)
	fmt.Println("  ログイン  : alice / password123")
	log.Fatal(<-errs)
}
