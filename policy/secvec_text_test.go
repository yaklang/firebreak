package policy

import "testing"

func TestSecVecTextFieldScope(t *testing.T) {
	good := SecVecTextField{Host: "docs.invalid", Path: "/edit", Method: "POST", Source: "json", Name: "description"}
	cfg := DefaultSecVecPolicy()
	cfg.LocalTextFields = []SecVecTextField{good}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*SecVecTextField){
		func(v *SecVecTextField) { v.Host = "*.invalid" },
		func(v *SecVecTextField) { v.Path = "/edit/*" },
		func(v *SecVecTextField) { v.Path = "/a/../edit" },
		func(v *SecVecTextField) { v.Method = "GET" },
		func(v *SecVecTextField) { v.Source = "header" },
		func(v *SecVecTextField) { v.Name = "redirectTo" },
		func(v *SecVecTextField) { v.Name = "onFocus" },
		func(v *SecVecTextField) { v.Name = "link_url" },
		func(v *SecVecTextField) { v.Name = "content[]" },
	} {
		x := good
		mutate(&x)
		cfg.LocalTextFields = []SecVecTextField{x}
		if cfg.Validate() == nil {
			t.Errorf("accepted %+v", x)
		}
	}
	cfg.LocalTextFields = []SecVecTextField{good, good}
	if cfg.Validate() == nil {
		t.Error("duplicate field")
	}
}
