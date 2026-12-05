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
	"sort"
	"sync"
	"time"

	"github.com/nakampany/saml-sso-demo/internal/saml"
	"github.com/nakampany/saml-sso-demo/internal/ui"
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

	// LoginHint はログイン画面に出す案内です（テスト用アカウントの説明など）。
	LoginHint string
	// StepMode が true のとき、発行した SAML Response を画面に表示し、ボタンを押すまで SP に送りません。
	StepMode bool

	mu       sync.Mutex
	sessions map[string]string // セッション ID → ユーザー名
}

const sessionCookie = "idp_session"

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", s.handleHome)
	mux.HandleFunc("/sso", s.handleSSO)
	mux.HandleFunc("/logout", s.handleLogout)
	return mux
}

// handleHome は IdP 自身のログイン状態と、登録済みの SP を表示します。
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentUser(r)
	sps := make([]ServiceProvider, 0, len(s.SPs))
	for _, sp := range s.SPs {
		sps = append(sps, sp)
	}
	sort.Slice(sps, func(i, j int) bool { return sps[i].EntityID < sps[j].EntityID })
	homeTmpl.Execute(w, map[string]any{"CSS": ui.CSS, "LoggedIn": ok, "User": user, "SPs": sps, "EntityID": s.EntityID})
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
		form := map[string]any{
			"CSS": ui.CSS, "SAMLRequest": rawRequest, "RelayState": relayState,
			"Request": req, "Hint": s.LoginHint, "Error": "",
		}
		if r.Method != http.MethodPost {
			loginTmpl.Execute(w, form)
			return
		}
		user, ok = s.authenticate(r.PostForm.Get("username"), r.PostForm.Get("password"))
		if !ok {
			form["Error"] = "ユーザー名かパスワードが違います"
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
	postTmpl.Execute(w, map[string]any{
		"CSS":          ui.CSS,
		"ACSURL":       sp.ACSURL,
		"SAMLResponse": base64.StdEncoding.EncodeToString(response),
		"RelayState":   relayState,
		"StepMode":     s.StepMode,
		"User":         user,
		"SkippedLogin": loggedIn,
		"XML":          ui.PrettyXML(string(response)),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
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

const pageHead = `<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{template "title" .}}</title><style>{{.CSS}}</style></head>
<body class="idp"><header><b>IdP</b><span>本人確認係</span></header><main>`

var homeTmpl = template.Must(template.New("home").Parse(`{{define "title"}}IdP{{end}}` + pageHead + `
<div class="card">
<h1>IdP の状態</h1>
{{if .LoggedIn}}
<p><span class="badge">ログイン中</span> <strong>{{.User.Name}}</strong>（{{.User.Email}}）</p>
<p class="muted">この状態でサービスを開くと、パスワードなしでログインできます。</p>
<div class="row"><a class="btn ghost" href="/logout">IdP からログアウト</a></div>
{{else}}
<p><span class="badge">未ログイン</span></p>
<p class="muted">サービス側の「IdP でログイン」を押すと、ここのログイン画面に案内されます。</p>
{{end}}
</div>
<div class="card">
<h2>登録済みのサービス（SP）</h2>
<table><tr><th>entityID</th><th>送り先（ACS）</th></tr>
{{range .SPs}}<tr><td><code>{{.EntityID}}</code></td><td><code>{{.ACSURL}}</code></td></tr>{{end}}</table>
<p class="muted">IdP の entityID: <code>{{.EntityID}}</code></p>
</div>
</main></body></html>`))

var loginTmpl = template.Must(template.New("login").Parse(`{{define "title"}}IdP ログイン{{end}}` + pageHead + `
<div class="card">
<h1>ログイン</h1>
<p class="muted">サービスからログインを求められています。</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<form method="post" action="/sso" style="display:grid;gap:12px">
<input type="hidden" name="SAMLRequest" value="{{.SAMLRequest}}">
<input type="hidden" name="RelayState" value="{{.RelayState}}">
<label for="username">ユーザー名<input id="username" type="text" name="username" autocomplete="username" autofocus></label>
<label for="password">パスワード<input id="password" type="password" name="password" autocomplete="current-password"></label>
<div class="row"><button class="btn" type="submit">ログイン</button></div>
</form>
{{if .Hint}}<p class="muted">{{.Hint}}</p>{{end}}
</div>
<div class="card">
<h2>受け取った AuthnRequest</h2>
<table>
<tr><th>依頼元（Issuer）</th><td><code>{{.Request.Issuer}}</code></td></tr>
<tr><th>依頼の ID</th><td><code>{{.Request.ID}}</code></td></tr>
<tr><th>返送先（ACS）</th><td><code>{{.Request.ACSURL}}</code></td></tr>
</table>
</div>
</main></body></html>`))

var postTmpl = template.Must(template.New("post").Parse(`{{define "title"}}サービスへ戻ります{{end}}<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>サービスへ戻ります</title><style>{{.CSS}}</style></head>
<body class="idp"{{if not .StepMode}} onload="document.forms[0].submit()"{{end}}><header><b>IdP</b><span>本人確認係</span></header><main>
<div class="card">
<form method="post" action="{{.ACSURL}}" style="display:grid;gap:10px">
<input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}">
<input type="hidden" name="RelayState" value="{{.RelayState}}">
{{if .StepMode}}
<h1>証明書（アサーション）を発行しました</h1>
<p><strong>{{.User.Name}}</strong> さんについての署名つき証明書です。{{if .SkippedLogin}}IdP にログイン済みだったので、パスワードは聞いていません。{{end}}</p>
<p class="muted">送り先: <code>{{.ACSURL}}</code></p>
<div class="row"><button class="btn" type="submit">サービスへ提出する</button></div>
{{else}}
<p>サービスへ戻っています…</p>
<noscript><button class="btn" type="submit">サービスへ戻る</button></noscript>
{{end}}
</form>
</div>
{{if .StepMode}}<div class="card"><h2>SAML Response の中身</h2><pre>{{.XML}}</pre></div>{{end}}
</main></body></html>`))
