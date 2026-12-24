package community

import (
	"context"
	"strings"
	"testing"
)

func TestCommunityYakRouter(t *testing.T) {
	for _, item := range builtinTraps {
		script, err := loadBuiltin(item)
		if err != nil {
			t.Fatal(err)
		}
		defer script.vm.Close()
		if err = script.check(context.Background()); err != nil {
			t.Fatal(item.ID, err)
		}
		if script.Preview.Code != 200 || len(script.Preview.Reply) == 0 || len(script.Supports) != 4 {
			t.Fatalf("%s: %+v / %v", item.ID, script.Preview, script.Supports)
		}
		if script.Preview.sensitive() {
			t.Fatal("normal request reported credential")
		}
		res, err := script.run(context.Background(), "POST", []string{"口令字段"}, true)
		if err != nil || len(res.Reports) != 2 || !res.sensitive() || res.Code == 200 {
			t.Fatal(item.ID, err, res)
		}
	}
	for _, bad := range []string{"return req[\"raw\"]", "if req[\"ip\"] { return }", "w.Write(req)", "for true {}", "w.Header().Set(\"Set-Cookie\",\"x\")", "report({\"kind\":\"anything\"})", "w.Write(\"" + strings.Repeat("a", 4097) + "\")", "w.WriteHeader(302)", "w.Write(\"ok\") } extra = func(){return", "w.Write(\"abc\")\ncall()"} {
		if _, err := safeRouter(routerHeader + " { " + bad + " }"); err == nil {
			t.Fatalf("accepted %.60s", bad)
		}
	}
}
