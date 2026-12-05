// Package sp はテスト用の SP（ログインして使う側のサービス）です。
// 自分ではパスワードを扱わず、IdP が発行したアサーションを検証してログインさせます。
package sp

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/nakampany/saml-sso-demo/internal/saml"
)

type Server struct {
	Name        string // 画面に出す名前。Cookie 名にも使う（localhost では Cookie がポートをまたぐため）
	BaseURL     string // 例: http://localhost:8082
	IDPEntityID string
	IDPSSOURL   string
	IDPCert     *x509.Certificate // 事前に登録した IdP の証明書

	mu       sync.Mutex
	pending  map[string]time.Time     // 送った AuthnRequest の ID → 期限
	sessions map[string]saml.Identity // セッション ID → 利用者
}

func (s *Server) EntityID() string { return s.BaseURL + "/saml/metadata" }
func (s *Server) ACSURL() string   { return s.BaseURL + "/saml/acs" }

func (s *Server) cookieName() string { return "sp_session_" + s.Name }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", s.handleHome)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("POST /saml/acs", s.handleACS)
	mux.HandleFunc("/logout", s.handleLogout)
	return mux
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	id, ok := s.currentIdentity(r)
	homeTmpl.Execute(w, struct {
		Service  string
		LoggedIn bool
		Identity saml.Identity
	}{s.Name, ok, id})
}

// handleLogin は AuthnRequest を作り、利用者を IdP へ送ります。
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	req := saml.AuthnRequest{
		ID:           saml.NewID(),
		Issuer:       s.EntityID(),
		Destination:  s.IDPSSOURL,
		ACSURL:       s.ACSURL(),
		IssueInstant: time.Now(),
	}
	redirect, err := req.RedirectURL("")
	if err != nil {
		http.Error(w, "ログインを開始できません", http.StatusInternalServerError)
		return
	}
	// 自分が出した依頼の ID を覚えておき、返ってきた Response と突き合わせる
	s.mu.Lock()
	if s.pending == nil {
		s.pending = map[string]time.Time{}
	}
	now := time.Now()
	for id, expires := range s.pending {
		if now.After(expires) {
			delete(s.pending, id)
		}
	}
	s.pending[req.ID] = now.Add(10 * time.Minute)
	s.mu.Unlock()

	http.Redirect(w, r, redirect, http.StatusFound)
}

// handleACS は IdP から（ブラウザ経由で）届いた SAML Response を受け取ります。
// ACS = Assertion Consumer Service。
func (s *Server) handleACS(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "リクエストが不正です", http.StatusBadRequest)
		return
	}
	responseXML, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLResponse"))
	if err != nil {
		http.Error(w, "SAMLResponse が不正です", http.StatusBadRequest)
		return
	}
	identity, err := saml.VerifyResponse(responseXML, saml.Expectation{
		IDPIssuer:  s.IDPEntityID,
		IDPCert:    s.IDPCert,
		SPEntityID: s.EntityID(),
		ACSURL:     s.ACSURL(),
		Now:        time.Now(),
		Skew:       30 * time.Second,
	})
	if err != nil {
		log.Printf("[%s] SAML Response を拒否: %v", s.Name, err)
		http.Error(w, "ログインできませんでした", http.StatusForbidden)
		return
	}
	// 自分が出した依頼への返事か確認し、一度使った ID は消す（同じ Response の使い回しを防ぐ）
	if !s.consumePending(identity.InResponseTo) {
		log.Printf("[%s] 覚えのない InResponseTo: %s", s.Name, identity.InResponseTo)
		http.Error(w, "ログインできませんでした", http.StatusForbidden)
		return
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	sessionID := hex.EncodeToString(b)
	s.mu.Lock()
	if s.sessions == nil {
		s.sessions = map[string]saml.Identity{}
	}
	s.sessions[sessionID] = *identity
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: sessionID, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(s.cookieName()); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) consumePending(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	expires, ok := s.pending[id]
	delete(s.pending, id)
	return ok && time.Now().Before(expires)
}

func (s *Server) currentIdentity(r *http.Request) (saml.Identity, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return saml.Identity{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.sessions[c.Value]
	return id, ok
}

var homeTmpl = template.Must(template.New("home").Parse(`<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{.Service}}</title></head>
<body style="font-family:sans-serif;max-width:480px;margin:48px auto;padding:0 16px">
<h1>{{.Service}}</h1>
{{if .LoggedIn}}
<p>ようこそ、<strong>{{.Identity.NameID}}</strong> さん。</p>
<ul>{{range $k, $v := .Identity.Attributes}}<li>{{$k}}: {{$v}}</li>{{end}}</ul>
<p><a href="/logout">このサービスからログアウト</a></p>
{{else}}
<p>ログインしていません。</p>
<p><a href="/login">IdP でログイン</a></p>
{{end}}
</body></html>`))
