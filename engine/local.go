package engine

import "github.com/yaklang/firebreak/policy"

// SetLocalSecVecPacketSink is an opt-in, in-process hook for the standalone
// console. The bytes are borrowed for this call only. The receiver must not
// block and is responsible for redaction. Never include them in a digest.
func (e *Engine) SetLocalSecVecPacketSink(fn func(string, []byte, policy.SecVecCapture)) {
	if fn == nil {
		e.localSecVecPacket.Store(nil)
		return
	}
	e.localSecVecPacket.Store(&fn)
}

func (e *Engine) localPacket(id string, wire []byte, capture policy.SecVecCapture) {
	if fn := e.localSecVecPacket.Load(); fn != nil {
		defer func() {
			if recover() != nil {
				e.recoveredPanics.Add(1)
			}
		}()
		(*fn)(id, wire, capture)
	}
}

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
