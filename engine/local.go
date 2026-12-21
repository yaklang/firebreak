package engine

import "github.com/yaklang/firebreak/policy"

// NewLocal creates an isolated engine without reading cached policies from
// the working directory. SecVec stays advisory even in rule enforcement mode.
func NewLocal() (*Engine, error) {
	e, err := newEngine("", "local", Options{})
	if err != nil {
		return nil, err
	}
	semantic := policy.DefaultSecVecPolicy()
	semantic.EnableTargetedInduction = false
	_, err = e.Apply(policy.Policy{Generation: 1, Rules: policy.Baseline(), SecVec: semantic})
	if err != nil {
		return nil, err
	}
	return e, nil
}
