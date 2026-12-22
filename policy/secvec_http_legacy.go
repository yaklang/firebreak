//go:build !minirehs_regions

package policy

const SecVecHTTPEnabled = false

func InspectSecVecHTTP([]byte, SecVecCapture, bool) (*SecVecHTTP, SecVecHTTPStats, error) {
	return nil, SecVecHTTPStats{}, ErrSecVecUnavailable
}
