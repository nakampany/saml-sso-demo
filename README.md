# saml-sso-demo

SAML 2.0 によるシングルサインオン（SSO）を、Go の標準ライブラリだけで書いたテスト実装です。
IdP（本人確認係）と SP（サービス）の両方が入っていて、ローカルだけでログインの流れを最初から最後まで試せます。

> **学習用です。本番では使わないでください。** 理由は「できないこと」を見てください。

## 動かし方

```sh
go run ./cmd/demo
```

IdP と SP 2 つがまとめて起動します。

| 画面 | URL |
| --- | --- |
| mail（SP） | http://localhost:8082 |
| chat（SP） | http://localhost:8083 |
| IdP | http://localhost:8081 |

確認の手順:

1. http://localhost:8082 を開き「IdP でログイン」を押す
2. IdP のログイン画面で `alice` / `password123` を入力する（`bob` も同じパスワード）
3. mail に戻り、ログイン済みになる。画面で検証結果と、受け取った SAML Response を確認できる
4. 「chat を開く」→「IdP でログイン」を押す → **パスワードを聞かれずに** ログインできる（これが SSO）
5. 「IdP の状態を見る」→「IdP からログアウト」のあと、サービスからログアウトしてもう一度ログインすると、今度はパスワードを聞かれる

IdP が発行した SAML Response を、SP に送る前に画面で確認したいとき:

```sh
go run ./cmd/demo -step
```

IdP と SP を別々のプロセスで動かすこともできます。IdP を最初に起動してください。
初回に `certs/` へ署名用の鍵と証明書が作られ、SP はその証明書を読み込みます。

```sh
go run ./cmd/idp                          # IdP   http://localhost:8081
go run ./cmd/sp -name mail -port 8082     # SP 1  http://localhost:8082
go run ./cmd/sp -name chat -port 8083     # SP 2  http://localhost:8083
```

テスト:

```sh
go test ./...
```

## 流れとコードの対応

| 手順 | 何が起きるか | コード |
| --- | --- | --- |
| ① | 利用者が SP の `/login` を開く | `internal/sp` `handleLogin` |
| ② | SP が AuthnRequest を作り、IdP へリダイレクト | `internal/saml/authnrequest.go` `RedirectURL` |
| ③ | IdP がログインさせる（ログイン済みなら省略） | `internal/idp` `handleSSO` |
| ④ | IdP が署名つきアサーションを発行 | `internal/saml/response.go` `BuildSignedResponse` |
| ⑤ | ブラウザが自動送信フォームで SP の `/saml/acs` に提出 | `internal/idp` `postTmpl` |
| ⑥ | SP が署名と中身を検証 | `internal/saml/verify.go` `VerifyResponse` |
| ⑦ | SP がセッションを作ってログイン完了 | `internal/sp` `handleACS` |

## SP が確認していること

`VerifyResponse` と `handleACS` で次を確認します。どれか 1 つでも外れたら拒否します。

- 署名が、**事前に登録した** IdP 証明書で検証できる（Response に入っている証明書は信用しない）
- アサーションと署名がそれぞれちょうど 1 つ（署名ラッピング攻撃の対策）
- 発行者が信頼する IdP である
- 宛先（Audience / Recipient）が自分である
- 有効期限内である
- 自分が出した AuthnRequest への返事である（InResponseTo）。一度使った ID は消す

## できないこと

- **本物の IdP（Okta、Microsoft Entra ID、Google Workspace など）とはつながりません。**
  XML 署名に必要な正規化（Exclusive C14N）を実装していないためです。
  IdP 側が最初から正規形の XML を出力し、SP 側は受け取ったバイト列をそのまま検証しています。
- メタデータの交換、シングルログアウト、アサーションの暗号化、AuthnRequest への署名はありません。
- セッションと利用者はメモリ上だけにあり、再起動で消えます。パスワードは平文です。
- HTTPS ではありません。IdP のログインフォームに CSRF 対策はありません。

本番で SAML の SP を作るなら [crewjam/saml](https://github.com/crewjam/saml) などの実績のあるライブラリを使ってください。
