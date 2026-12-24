package engine

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

func TestLocalSecVecScalarAdmission(t *testing.T) {
	local, err := NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	const query = "/products?item=912"
	const agent = "User-Agent: sqlmap/1.8.1\r\n"
	for _, tc := range []struct {
		name, path, headers string
		block, report       bool
	}{
		{"custom", query, "X-Item: 42 AND 51=51\r\n", true, true},
		{"static", "/ui/item.js", "X-Item: 42 AND 51=51\r\n", true, true},
		{"cookie", query, "Cookie: lang=es; item=42 AND 4 LIKE 4\r\n", true, true},
		{"escaped", query, "Cookie: item=42%20AND%204%3D4\r\n", true, true},
		{"width", "/products?item=" + url.QueryEscape("４２ ＡＮＤ ７＝７"), "", true, true},
		{"width-cookie", query, "Cookie: item=４２ ＡＮＤ ７＝７\r\n", true, true},
		{"nbsp-cookie", query, "Cookie: item=23%C2%A0AND%C2%A065%3D65\r\n", true, true},
		{"wide-space", query, "X-Order: ４２　ＡＮＤ　７＝７\r\n", true, true},
		{"width-label", "/products?item=" + url.QueryEscape("４２ ＡＮＤ ７＝７ 说明"), "", false, false},
		{"catalog", "/products?item=information_schema.columns", "", true, true},
		{"scanner", query, agent, false, true},
		{"both", "/products?item=42+AND+7%3D7", agent, true, true},
		{"number", query, "X-Trace: 3420\r\nCookie: n=000034\r\n", false, false},
		{"formula", query, "X-Trace: 7=7\r\nCookie: n=23+27\r\n", false, false},
		{"prose", query, "X-Display: 3 and 1=1 pm\r\n", false, false},
		{"split", query, "Cookie: first=23 AND; other=7=7\r\n", false, false},
		{"normal", query, "User-Agent: Mozilla/5.0 (compatible; catalog/1.0)\r\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := "GET " + tc.path + " HTTP/1.1\r\nHost: local.invalid\r\n" + tc.headers + "\r\n"
			for _, observe := range []bool{false, true} {
				status, hits, err := local.Exercise(context.Background(), policy.Sample{RawRequest: wire}, 1, observe)
				if err != nil || (status == http.StatusForbidden) != (tc.block && !observe) || (len(hits) != 0) != tc.report {
					t.Errorf("observe=%t status=%d matches=%d err=%v", observe, status, len(hits), err)
				}
				if len(hits) > 0 && !tc.block && (hits[0].Decision != "observe" || hits[0].WouldDecision != "") {
					t.Errorf("unexpected action %q/%q", hits[0].Decision, hits[0].WouldDecision)
				}
			}
		})
	}
}

func TestSQLScoringViewScope(t *testing.T) {
	const wide = "４２ ＡＮＤ ７＝７"
	if got := secvec.NumericSQLScoringView(wide); got != "42 AND 7=7" {
		t.Fatalf("comparison scoring view %q", got)
	}
	for _, text := range []string{"５０％", "４２", "４２ AND ７", "７＝７", wide + "kg", "订单" + wide, wide + "\n", strings.Repeat("８", 90) + wide} {
		if secvec.NumericSQLScoringView(text) != text {
			t.Errorf("altered unrelated field %q", text)
		}
	}
}

func TestHeaderAdmissionBoundaries(t *testing.T) {
	for _, v := range []string{"sqlmap/1.", "nmap/1..2", "sqlmap/1.1 text", "Mozilla/5.0 (compatible; sqlmap/1.1)", "sqlmap/X"} {
		if scannerProduct(v) {
			t.Errorf("invalid standalone scanner product %q", v)
		}
	}
	for _, v := range []string{"12items and 4=4", "Ｒｅｐｏｒｔ 1 and 1=1", "2026.8.1", "12.3", "1 and", "501 USD"} {
		if needsSecVecHeader("X-Item", v) {
			t.Errorf("unrelated field admitted %q", v)
		}
	}
	if !needsSecVecHeader("X-Item", "４２ ＡＮＤ ７＝７") || !needsSecVecHeader("cookie", "lang=en; c=8%20AND%204%3D4") {
		t.Fatal("missing scalar header evidence")
	}
}
