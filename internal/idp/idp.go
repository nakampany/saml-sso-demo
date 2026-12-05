// Package idp はテスト用の IdP（本人確認係）です。
// ID とパスワードでログインさせ、登録済みの SP に署名つきアサーションを送ります。
package idp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"net/http"
	"sync"
	"time"

	"github.com/nakampany/saml-sso-demo/internal/saml"
)

// ServiceProvider は IdP に事前登録された SP です。
// アサーションは必ずここに登録した ACSURL に送ります（リクエストに書かれた URL は信用しない）。
type ServiceProvider struct {
	EntityID string
	ACSURL   string
}

// User はテスト用の利用者です。パスワードを平文で持つのはテスト実装だからです。
type User struct {
	Name     string
	Password string
	Email    string
}

type Server struct {
	EntityID string
	Key      *rsa.PrivateKey
	Cert     *x509.Certificate
	SPs      map[string]ServiceProvider // entityID → SP
	Users    map[string]User            // ユーザー名 → User

	mu       sync.Mutex
	sessions map[string]string // セッション ID → ユーザー名
}

const sessionCookie = "idp_session"

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/sso", s.handleSSO)
	mux.HandleFunc("/logout", s.handleLogout)
	return mux
}

// handleSSO は SP から回ってきた利用者を受け付けます。
// IdP にログイン済みならパスワードを聞かずにアサーションを発行します。これが SSO です。
func (s *Server) handleSSO(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "リクエストが不正です", http.StatusBadRequest)
		return
	}
	rawRequest := r.Form.Get("SAMLRequest")
	relayState := r.Form.Get("RelayState")

	req, err := saml.ParseAuthnRequest(rawRequest)
	if err != nil {
		http.Error(w, "SAMLRequest が不正です", http.StatusBadRequest)
		return
	}
	sp, ok := s.SPs[req.Issuer]
	if !ok {
		http.Error(w, "登録されていないサービスです", http.StatusForbidden)
		return
	}
	if req.ACSURL != "" && req.ACSURL != sp.ACSURL {
		http.Error(w, "登録と違う送り先です", http.StatusForbidden)
		return
	}

	user, loggedIn := s.currentUser(r)
	if !loggedIn {
		form := loginForm{SAMLRequest: rawRequest, RelayState: relayState, Service: sp.EntityID}
		if r.Method != http.MethodPost {
			loginTmpl.Execute(w, form)
			return
		}
		user, ok = s.authenticate(r.PostForm.Get("username"), r.PostForm.Get("password"))
		if !ok {
			form.Error = "ユーザー名かパスワードが違います"
			w.WriteHeader(http.StatusUnauthorized)
			loginTmpl.Execute(w, form)
			return
		}
		s.startSession(w, user.Name)
	}

	response, err := saml.BuildSignedResponse(saml.ResponseParams{
		Issuer:       s.EntityID,
		Audience:     sp.EntityID,
		ACSURL:       sp.ACSURL,
		InResponseTo: req.ID,
		NameID:       user.Name,
		Attributes:   map[string]string{"email": user.Email},
		Now:          time.Now(),
		Validity:     5 * time.Minute,
	}, s.Key, s.Cert.Raw)
	if err != nil {
		http.Error(w, "アサーションを発行できません", http.StatusInternalServerError)
		return
	}
	// HTTP-POST バインディング: 自動送信フォームで、ブラウザ経由で SP に届ける
	postTmpl.Execute(w, postForm{
		ACSURL:       sp.ACSURL,
		SAMLResponse: base64.StdEncoding.EncodeToString(response),
		RelayState:   relayState,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("IdP からログアウトしました"))
}

func (s *Server) authenticate(name, password string) (User, bool) {
	u, ok := s.Users[name]
	if !ok || subtle.ConstantTimeCompare([]byte(u.Password), []byte(password)) != 1 {
		return User{}, false
	}
	return u, true
}

func (s *Server) currentUser(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return User{}, false
	}
	s.mu.Lock()
	name, ok := s.sessions[c.Value]
	s.mu.Unlock()
	if !ok {
		return User{}, false
	}
	u, ok := s.Users[name]
	return u, ok
}

func (s *Server) startSession(w http.ResponseWriter, name string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	id := hex.EncodeToString(b)
	s.mu.Lock()
	if s.sessions == nil {
		s.sessions = map[string]string{}
	}
	s.sessions[id] = name
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

type loginForm struct {
	SAMLRequest, RelayState, Service, Error string
}

type postForm struct {
	ACSURL, SAMLResponse, RelayState string
}

var loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>IdP ログイン</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:48px auto;padding:0 16px">
<h1>IdP ログイン</h1>
<p><code>{{.Service}}</code> がログインを求めています。</p>
{{if .Error}}<p style="color:#b00020">{{.Error}}</p>{{end}}
<form method="post" action="/sso">
<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}">
<input type="hidden" name="RelayState" value="{{.RelayState}}">
<p><label>ユーザー名<br><input name="username" autofocus></label></p>
<p><label>パスワード<br><input name="password" type="password"></label></p>
<button type="submit">ログイン</button>
</form>
</body></html>`))

var postTmpl = template.Must(template.New("post").Parse(`<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>サービスへ戻ります</title></head>
<body onload="document.forms[0].submit()">
<form method="post" action="{{.ACSURL}}">
<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}">
<input type="hidden" name="RelayState" value="{{.RelayState}}">
<noscript><button type="submit">サービスへ戻る</button></noscript>
</form>
</body></html>`))
