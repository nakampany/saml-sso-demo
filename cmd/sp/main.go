// テスト用 SP を起動します。ポートを変えて 2 つ起動すると SSO を試せます。
//
//	go run ./cmd/sp -name mail -port 8082
//	go run ./cmd/sp -name chat -port 8083
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"

	"github.com/nakampany/saml-sso-demo/internal/saml"
	"github.com/nakampany/saml-sso-demo/internal/sp"
)

func main() {
	name := flag.String("name", "mail", "サービス名")
	port := flag.Int("port", 8082, "待ち受けポート（IdP には 8082 と 8083 が登録済み）")
	idpBase := flag.String("idp", "http://localhost:8081", "IdP の URL")
	idpCert := flag.String("idp-cert", "certs/idp-cert.pem", "IdP の証明書（先に IdP を起動すると作られる）")
	flag.Parse()

	cert, err := saml.LoadCert(*idpCert)
	if err != nil {
		log.Fatalf("IdP の証明書を読めません。先に go run ./cmd/idp を起動してください: %v", err)
	}
	base := fmt.Sprintf("http://localhost:%d", *port)
	srv := &sp.Server{
		Name:        *name,
		BaseURL:     base,
		IDPEntityID: *idpBase + "/metadata",
		IDPSSOURL:   *idpBase + "/sso",
		IDPCert:     cert,
		Links:       []sp.Link{{Label: "IdP の状態を見る", URL: *idpBase}},
	}
	log.Printf("SP %q: %s", *name, base)
	log.Fatal(http.ListenAndServe(fmt.Sprintf("localhost:%d", *port), srv.Handler()))
}
