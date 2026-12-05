// Package ui は IdP と SP の画面で共通に使う見た目と、XML の表示用整形です。
package ui

import (
	"html/template"
	"strings"
)

// CSS は全画面共通のスタイルです。IdP は青緑、SP は紺を基調にして、今どちらの画面かを見分けやすくしています。
const CSS template.CSS = `
:root{--paper:#f2f5f9;--surface:#fff;--ink:#17223b;--muted:#586581;--line:#d3dae6;--accent:#1d4ed8;--soft:#e4ecff;--ok:#0b7a52;--ng:#b00020}
body.idp{--accent:#0b7a75;--soft:#dff3f1}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--paper:#10161f;--surface:#19212f;--ink:#e7ebf3;--muted:#9ba7bd;--line:#2f3b52;--accent:#8fb0ff;--soft:#1c2a4d;--ok:#5fd3a4;--ng:#ff8a9a}
body.idp{--accent:#58d0c5;--soft:#143836}}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font-family:"Hiragino Sans","Yu Gothic",system-ui,sans-serif;line-height:1.7}
header{background:var(--accent);color:var(--surface);padding:10px 18px;display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
header b{font-size:1.1rem}header span{font-size:.8rem;opacity:.85}
main{max-width:640px;margin:0 auto;padding:22px 16px 48px;display:grid;gap:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:16px 18px;display:grid;gap:10px}
h1{font-size:1.3rem;margin:0}h2{font-size:1rem;margin:0}p{margin:0}
.muted{color:var(--muted);font-size:.88rem}
.btn{display:inline-block;background:var(--accent);color:var(--surface);border:0;border-radius:8px;padding:10px 18px;font:inherit;font-weight:700;text-decoration:none;cursor:pointer}
.btn.ghost{background:transparent;color:var(--accent);border:1.5px solid var(--accent)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
label{display:grid;gap:4px;font-size:.88rem}
input[type=text],input[type=password]{font:inherit;padding:9px 10px;border:1px solid var(--line);border-radius:8px;background:var(--paper);color:var(--ink);width:100%}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:500;white-space:nowrap;width:1%}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85em;overflow-wrap:anywhere}
pre{margin:0;background:var(--paper);border:1px solid var(--line);border-radius:8px;padding:10px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere;max-height:360px;overflow-y:auto}
.badge{display:inline-block;background:var(--soft);color:var(--accent);border-radius:99px;padding:2px 10px;font-size:.8rem;font-weight:700}
.err{color:var(--ng);font-weight:700}
ul.checks{list-style:none;margin:0;padding:0;display:grid;gap:4px;font-size:.92rem}
ul.checks li::before{content:"✓ ";color:var(--ok);font-weight:700}
summary{cursor:pointer;font-weight:700}
ol.steps{margin:0;padding-left:1.3em;display:grid;gap:4px}
`

// PrettyXML は 1 行で届く SAML の XML を、画面で読めるように改行と字下げを入れます（表示専用）。
func PrettyXML(s string) string {
	var b strings.Builder
	depth := 0
	for _, line := range strings.Split(strings.ReplaceAll(s, "><", ">\n<"), "\n") {
		closing := strings.HasPrefix(line, "</")
		if closing && depth > 0 {
			depth--
		}
		b.WriteString(strings.Repeat("  ", depth))
		b.WriteString(line)
		b.WriteByte('\n')
		if strings.HasPrefix(line, "<") && !closing && !strings.Contains(line, "</") && !strings.HasSuffix(line, "/>") {
			depth++
		}
	}
	return b.String()
}
