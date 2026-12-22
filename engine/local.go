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

// LocalPolicy installs only operator-enabled rules. Local WAFs use the calibrated
// attack threshold. HTTP shadow suggestions are never enforcement instructions.
func LocalPolicy(generation int64, rules []policy.Version) policy.Policy {
	sv := policy.DefaultSecVecPolicy()
	sv.Mode = policy.SecVecModeBalanced
	sv.EnableTargetedInduction = false
	return policy.Policy{Generation: generation, Rules: rules, SecVec: sv}
}

// NewLocal creates a standalone engine. Neither an edge ID nor a distributed
// policy can opt a Core-managed node into standalone enforcement.
func NewLocal() (*Engine, error) {
	e, err := newEngine("", "local", Options{})
	if err != nil {
		return nil, err
	}
	e.standalone = true
	_, err = e.Apply(LocalPolicy(1, nil))
	if err != nil {
		return nil, err
	}
	return e, nil
}

// LocalSecVecEnforcement reports whether this inspector can protect an inline
// site without templates. The caller must still respect site observation mode.
func (e *Engine) LocalSecVecEnforcement() bool {
	if e == nil || !e.standalone {
		return false
	}
	snap := e.snapshot.Load()
	return snap != nil && snap.secvec != nil && e.localSecVecMode(snap.secvec.cfg.EffectiveMode())
}

func (e *Engine) localSecVecMode(mode string) bool {
	return e.standalone && (mode == policy.SecVecModeBalanced || mode == policy.SecVecModeStrict)
}
