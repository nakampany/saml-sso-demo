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
	"github.com/nakampany/saml-sso-demo/internal/ui"
)

// Link は画面に出す他のページへのリンクです（もう一方のサービスや IdP）。
type Link struct {
	Label, URL string
}

// session はログイン中の利用者と、検証に通った SAML Response（画面表示用）です。
type session struct {
	Identity    saml.Identity
	ResponseXML string
	LoggedInAt  time.Time
}

type Server struct {
	Name        string // 画面に出す名前。Cookie 名にも使う（localhost では Cookie がポートをまたぐため）
	BaseURL     string // 例: http://localhost:8082
	IDPEntityID string
	IDPSSOURL   string
	IDPCert     *x509.Certificate // 事前に登録した IdP の証明書
	Links       []Link            // 画面に出すリンク（なくてもよい）

	mu       sync.Mutex
	pending  map[string]time.Time // 送った AuthnRequest の ID → 期限
	sessions map[string]session   // セッション ID → 利用者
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
	sess, ok := s.currentSession(r)
	homeTmpl.Execute(w, map[string]any{
		"CSS": ui.CSS, "Service": s.Name, "LoggedIn": ok, "Session": sess, "Links": s.Links,
		"EntityID": s.EntityID(), "IDP": s.IDPEntityID,
		"LoggedInAt": sess.LoggedInAt.Format("15:04:05"),
		"XML":        ui.PrettyXML(sess.ResponseXML),
	})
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
		s.sessions = map[string]session{}
	}
	s.sessions[sessionID] = session{Identity: *identity, ResponseXML: string(responseXML), LoggedInAt: time.Now()}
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

func (s *Server) currentSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		return session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[c.Value]
	return sess, ok
}

var homeTmpl = template.Must(template.New("home").Parse(`<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Service}}</title><style>{{.CSS}}</style></head>
<body><header><b>{{.Service}}</b><span>サービス（SP）</span></header><main>
{{if .LoggedIn}}
<div class="card">
<h1>ようこそ、{{.Session.Identity.NameID}} さん</h1>
<p><span class="badge">ログイン中</span> <span class="muted">{{.LoggedInAt}} に IdP の証明書でログイン</span></p>
<table>
<tr><th>NameID</th><td>{{.Session.Identity.NameID}}</td></tr>
{{range $k, $v := .Session.Identity.Attributes}}<tr><th>{{$k}}</th><td>{{$v}}</td></tr>{{end}}
</table>
<div class="row"><a class="btn ghost" href="/logout">このサービスからログアウト</a></div>
<p class="muted">ここでログアウトしても IdP にはログインしたままです。もう一度ログインするとパスワードなしで戻れます。</p>
</div>
<div class="card">
<h2>このサービスが確認したこと</h2>
<ul class="checks">
<li>署名が、登録済みの IdP 証明書で検証できた</li>
<li>発行者が <code>{{.IDP}}</code> だった</li>
<li>宛先がこのサービス（<code>{{.EntityID}}</code>）だった</li>
<li>有効期限内だった</li>
<li>このサービスが出した依頼（<code>{{.Session.Identity.InResponseTo}}</code>）への返事だった</li>
</ul>
<details><summary>受け取った SAML Response を見る</summary><pre>{{.XML}}</pre></details>
</div>
{{else}}
<div class="card">
<h1>ログインしていません</h1>
<p class="muted">このサービスはパスワードを持っていません。本人確認は IdP に任せます。</p>
<div class="row"><a class="btn" href="/login">IdP でログイン</a></div>
</div>
{{end}}
{{if .Links}}<div class="card"><h2>ほかの画面</h2><div class="row">{{range .Links}}<a class="btn ghost" href="{{.URL}}">{{.Label}}</a>{{end}}</div></div>{{end}}
</main></body></html>`))
