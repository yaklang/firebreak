package community

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"unicode/utf8"
)

// CE exposes a bounded subset of the same honeypotRouter hook used by Edge.
// Re-emit only known operations and quoted constants. Never evaluate the raw
// editor text, even in the offline tester. No globals, user-defined calls,
// loops, dynamic member access, untrusted values or external IO are available.
const routerHeader = "honeypotRouter = func(token, req, w, report, ctx)"
const maxRouterSize = 16 << 10
const maxReply = 4096

type routerSource struct {
	lex        scanner.Scanner
	tok        rune
	value      string
	err        error
	out        strings.Builder
	statements int
	writes     int
	bytes      int
}

func safeRouter(source string) (string, error) {
	if len(source) > maxRouterSize || !utf8.ValidString(source) {
		return "", errors.New("Yak 脚本须为 UTF-8 文本，最大 16 KiB")
	}
	var p routerSource
	p.lex.Init(strings.NewReader(source))
	p.lex.Error = func(_ *scanner.Scanner, msg string) { p.fail(msg) }
	p.next()
	p.want("honeypotRouter", "=", "func", "(", "token", ",", "req", ",", "w", ",", "report", ",", "ctx", ")")
	// CE binds a fixed path. Only the router runs; the entry callback is inert.
	p.out.WriteString("honeypotEntry = func(token, ctx) { return token }\n" + routerHeader + " ")
	p.block(0)
	if p.writes == 0 {
		p.fail("请用 w.WriteHeader 或 w.Write 定义响应")
	}
	if p.tok != scanner.EOF {
		p.fail("只允许定义一个 honeypotRouter")
	}
	if p.err != nil {
		return "", p.err
	}
	return p.out.String(), nil
}
func (p *routerSource) fail(msg string) {
	if p.err == nil {
		p.err = fmt.Errorf("Yak 第 %d 行 · %s", max(1, p.lex.Line), msg)
	}
}
func (p *routerSource) next() {
	p.tok = p.lex.Scan()
	p.value = p.lex.TokenText()
}
func (p *routerSource) take(t string) bool {
	if p.err != nil || p.value != t {
		return false
	}
	p.next()
	return true
}
func (p *routerSource) want(ts ...string) {
	for _, t := range ts {
		if !p.take(t) {
			p.fail("需要 " + t)
			return
		}
	}
}
func (p *routerSource) literal() string {
	if p.tok != scanner.String && p.tok != scanner.RawString {
		p.fail("请使用双引号或反引号字符串")
		return ""
	}
	v, err := strconv.Unquote(p.value)
	if err != nil || !utf8.ValidString(v) {
		p.fail("字符串无效")
	}
	p.next()
	return v
}
func (p *routerSource) condition() {
	for terms := 0; p.err == nil; terms++ {
		if terms >= 8 {
			p.fail("一个条件最多组合 8 项")
			return
		}
		if p.take("!") {
			p.out.WriteString("!")
		}
		p.want("req", "[")
		field := p.literal()
		p.want("]")
		if !slices.Contains([]string{"method", "sensitive", "account", "password", "token", "authorization", "body"}, field) {
			p.fail("req 只提供 method 和已脱敏的线索标记")
			return
		}
		fmt.Fprintf(&p.out, "req[%q]", field)
		if field == "method" {
			op := p.value
			if op != "!" && op != "=" {
				p.fail("method 只支持 == 或 !=")
				return
			}
			p.want(op, "=")
			method := p.literal()
			if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS", "DELETE", "TRACE", "OTHER"}, method) {
				p.fail("请使用大写 HTTP 方法")
			}
			fmt.Fprintf(&p.out, " %s= %q", op, method)
		}
		if p.value != "&" && p.value != "|" {
			return
		}
		op := p.value
		p.want(op, op)
		p.out.WriteString(" " + op + op + " ")
	}
}
func (p *routerSource) block(depth int) {
	if depth > 6 {
		p.fail("条件最多嵌套 6 层")
		return
	}
	p.want("{")
	p.out.WriteString("{\n")
	for p.err == nil && p.value != "}" {
		p.statements++
		if p.statements > 64 {
			p.fail("最多 64 条语句")
			return
		}
		switch {
		case p.take("if"):
			p.out.WriteString("if ")
			parens := p.take("(")
			p.condition()
			if parens {
				p.want(")")
			}
			p.out.WriteByte(' ')
			p.block(depth + 1)
			if p.take("else") {
				p.out.WriteString(" else ")
				p.block(depth + 1)
			}
		case p.take("return"):
			p.out.WriteString("return")
		case p.take("report"):
			p.want("(", "{")
			if p.literal() != "kind" {
				p.fail("report 首项必须是 kind")
			}
			p.want(":")
			kind := p.literal()
			if !slices.Contains([]string{"credential", "anomaly", "custom", "download", "beacon"}, kind) {
				p.fail("未知的线索类型")
			}
			fmt.Fprintf(&p.out, "report({\"kind\": %q", kind)
			seen := map[string]bool{}
			for p.take(",") {
				name := p.literal()
				p.want(":")
				if seen[name] {
					p.fail("请勿重复填写 " + name)
				}
				seen[name] = true
				switch name {
				case "notes":
					notes := p.literal()
					if len(notes) > 512 || strings.ContainsAny(notes, "\r\n\x00") {
						p.fail("线索说明最多 512 字节，不能换行")
					}
					fmt.Fprintf(&p.out, ", \"notes\": %q", notes)
				case "fields":
					p.staticFields()
				default:
					p.fail("仅允许添加静态 notes 和 fields")
				}
			}
			p.want("}", ")")
			p.out.WriteString("})")
		case p.take("w"):
			p.want(".")
			switch {
			case p.take("WriteHeader"):
				p.writes++
				p.want("(")
				code, err := strconv.Atoi(p.value)
				if err != nil || p.tok != scanner.Int || !slices.Contains([]int{200, 201, 202, 400, 401, 403, 404, 405, 409, 429, 503}, code) {
					p.fail("仅支持 200、201、202、400、401、403、404、405、409、429、503")
				}
				p.next()
				p.want(")")
				fmt.Fprintf(&p.out, "w.WriteHeader(%d)", code)
			case p.take("Write"):
				p.writes++
				p.want("(")
				body := p.literal()
				p.bytes += len(body)
				if p.bytes > maxReply {
					p.fail("响应正文合计最多 4 KiB")
				}
				p.want(")")
				fmt.Fprintf(&p.out, "w.Write(%q)", body)
			case p.take("Header"):
				p.want("(", ")", ".", "Set", "(")
				if p.literal() != "Content-Type" {
					p.fail("只允许设置 Content-Type")
				}
				p.want(",")
				mime := p.literal()
				if mime != "application/json" && mime != "text/plain" && mime != "text/plain; charset=utf-8" {
					p.fail("只允许 JSON 或纯文本响应")
				}
				p.want(")")
				fmt.Fprintf(&p.out, "w.Header().Set(\"Content-Type\", %q)", mime)
			default:
				p.fail("只支持 Write、WriteHeader 和 Header().Set")
			}
		default:
			p.fail("只支持 if / else、report、w 写入响应和 return")
		}
		p.take(";")
		p.out.WriteByte('\n')
	}
	p.want("}")
	p.out.WriteByte('}')
}

// Re-emit quoted constants only. Dynamic expressions stay exclusive to
// locally trusted ZIP scripts, never the compatibility editor.
func (p *routerSource) staticFields() {
	p.want("{")
	p.out.WriteString(", \"fields\": {")
	seen := map[string]bool{}
	for p.err == nil && p.value != "}" {
		key := p.literal()
		p.want(":")
		value := p.literal()
		if len(seen) >= 16 || key == "" || seen[key] || len(key) > 64 || len(value) > 1024 {
			p.fail("fields 最多 16 项，键名不可重复且最长 64 字节，值最长 1024 字节")
			return
		}
		if len(seen) > 0 {
			p.out.WriteString(", ")
		}
		seen[key] = true
		fmt.Fprintf(&p.out, "%q: %q", key, value)
		if !p.take(",") {
			break
		}
	}
	p.want("}")
	p.out.WriteString("}")
}
