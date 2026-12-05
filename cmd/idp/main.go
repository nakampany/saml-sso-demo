// テスト用 IdP を起動します。
//
//	go run ./cmd/idp
package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/nakampany/saml-sso-demo/internal/idp"
	"github.com/nakampany/saml-sso-demo/internal/saml"
)

func main() {
	addr := flag.String("addr", "localhost:8081", "待ち受けアドレス")
	base := flag.String("base", "http://localhost:8081", "この IdP の外から見た URL")
	certs := flag.String("certs", "certs", "鍵と証明書を置くディレクトリ")
	step := flag.Bool("step", false, "SAML Response を画面に表示し、ボタンを押すまで SP に送らない")
	flag.Parse()

	key, cert, err := saml.LoadOrCreateKeyPair(*certs, "saml-sso-demo idp")
	if err != nil {
		log.Fatal(err)
	}

	// 登録済みの SP。本物の IdP では管理画面から登録する部分
	sps := map[string]idp.ServiceProvider{}
	for _, spBase := range []string{"http://localhost:8082", "http://localhost:8083"} {
		entityID := spBase + "/saml/metadata"
		sps[entityID] = idp.ServiceProvider{EntityID: entityID, ACSURL: spBase + "/saml/acs"}
	}

	srv := &idp.Server{
		EntityID: *base + "/metadata",
		Key:      key,
		Cert:     cert,
		SPs:      sps,
		Users: map[string]idp.User{
			"alice": {Name: "alice", Password: "password123", Email: "alice@example.com"},
			"bob":   {Name: "bob", Password: "password123", Email: "bob@example.com"},
		},
		LoginHint: "テスト用アカウント: alice または bob、パスワードは password123",
		StepMode:  *step,
	}
	log.Printf("IdP: %s （証明書: %s/idp-cert.pem）", *base, *certs)
	log.Fatal(http.ListenAndServe(*addr, srv.Handler()))
}
