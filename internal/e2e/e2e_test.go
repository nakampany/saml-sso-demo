// Package e2e は IdP と SP 2 つを実際に立てて、ブラウザの代わりに HTTP クライアントでログインの流れを通します。
package e2e

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/nakampany/saml-sso-demo/internal/idp"
	"github.com/nakampany/saml-sso-demo/internal/saml"
	"github.com/nakampany/saml-sso-demo/internal/sp"
)

// lateServer は URL が決まってからハンドラを差し込めるテストサーバーです。
func lateServer(t *testing.T) (*httptest.Server, *http.Handler) {
	var h http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	return ts, &h
}

func TestSingleSignOn(t *testing.T) {
	key, cert, err := saml.GenerateKeyPair("e2e idp")
	if err != nil {
		t.Fatal(err)
	}
	idpTS, idpH := lateServer(t)
	mailTS, mailH := lateServer(t)
	chatTS, chatH := lateServer(t)

	newSP := func(name, base string) *sp.Server {
		return &sp.Server{Name: name, BaseURL: base, IDPEntityID: idpTS.URL + "/metadata", IDPSSOURL: idpTS.URL + "/sso", IDPCert: cert}
	}
	mail, chat := newSP("mail", mailTS.URL), newSP("chat", chatTS.URL)
	*mailH, *chatH = mail.Handler(), chat.Handler()
	*idpH = (&idp.Server{
		EntityID: idpTS.URL + "/metadata", Key: key, Cert: cert,
		SPs: map[string]idp.ServiceProvider{
			mail.EntityID(): {EntityID: mail.EntityID(), ACSURL: mail.ACSURL()},
			chat.EntityID(): {EntityID: chat.EntityID(), ACSURL: chat.ACSURL()},
		},
		Users: map[string]idp.User{"alice": {Name: "alice", Password: "pw", Email: "alice@example.com"}},
	}).Handler()

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	// 1つ目のサービス: IdP のログイン画面が出る
	page := get(t, browser, mailTS.URL+"/login")
	if !strings.Contains(page, `name="password"`) {
		t.Fatalf("ログイン画面が出るはず:\n%s", page)
	}

	// パスワードを間違えると先に進めない
	wrong := post(t, browser, idpTS.URL+"/sso", url.Values{
		"SAMLRequest": {field(t, page, "SAMLRequest")}, "username": {"alice"}, "password": {"wrong"},
	})
	if strings.Contains(wrong, "SAMLResponse") {
		t.Fatal("間違ったパスワードでアサーションが発行された")
	}

	// 正しいパスワードでログイン → 自動送信フォームが返る → SP に提出
	autoPost := post(t, browser, idpTS.URL+"/sso", url.Values{
		"SAMLRequest": {field(t, page, "SAMLRequest")}, "username": {"alice"}, "password": {"pw"},
	})
	if action(t, autoPost) != mail.ACSURL() {
		t.Fatalf("送り先が違う: %s", action(t, autoPost))
	}
	firstResponse := field(t, autoPost, "SAMLResponse")
	home := post(t, browser, mail.ACSURL(), url.Values{"SAMLResponse": {firstResponse}})
	if !strings.Contains(home, "alice") || !strings.Contains(home, "alice@example.com") {
		t.Fatalf("mail にログインできていない:\n%s", home)
	}

	// 2つ目のサービス: ログイン画面なしでアサーションが発行される（これが SSO）
	autoPost = get(t, browser, chatTS.URL+"/login")
	if strings.Contains(autoPost, `name="password"`) {
		t.Fatal("2つ目のサービスでもパスワードを聞かれた")
	}
	home = post(t, browser, action(t, autoPost), url.Values{"SAMLResponse": {field(t, autoPost, "SAMLResponse")}})
	if !strings.Contains(home, "alice") {
		t.Fatalf("chat にログインできていない:\n%s", home)
	}

	// 攻撃: 同じ Response の使い回し、別の SP への持ち込みは拒否される
	stranger := &http.Client{}
	for name, acs := range map[string]string{"使い回し": mail.ACSURL(), "別のSPへ持ち込み": chat.ACSURL()} {
		resp, err := stranger.PostForm(acs, url.Values{"SAMLResponse": {firstResponse}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: 403 のはずが %d", name, resp.StatusCode)
		}
	}
}

func get(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return body(t, resp)
}

func post(t *testing.T, c *http.Client, u string, form url.Values) string {
	t.Helper()
	resp, err := c.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	return body(t, resp)
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func field(t *testing.T, page, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("%s が見つからない:\n%s", name, page)
	}
	return html.UnescapeString(m[1])
}

func action(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`action="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("form が見つからない:\n%s", page)
	}
	return html.UnescapeString(m[1])
}
