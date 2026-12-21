package sitemap

import (
	"fmt"
	"net/url"
	"strings"
)

type ObservedParam struct {
	Location ParamLocation
	Name     string
	Value    string
	Type     ParamType
}

type TokenizedSegment struct {
	Kind         string // static | param
	Key          string
	RawPrimary   string
	InferredType ParamType
	MatrixParams []ObservedParam
}

type TokenizedURL struct {
	CanonicalPath string
	Segments      []TokenizedSegment
	QueryParams   []ObservedParam
}

// TokenizeURL splits path blocks by '/', then sub-splits semicolon matrix blocks
// (;k=v or positional ;val) and extracts typed query parameters.
func TokenizeURL(rawPath, rawQuery string) TokenizedURL {
	cleanPath := rawPath
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		if rawQuery == "" {
			rawQuery = cleanPath[idx+1:]
		}
		cleanPath = cleanPath[:idx]
	}

	rawSegs := strings.Split(cleanPath, "/")
	segments := make([]TokenizedSegment, 0, len(rawSegs))
	canonParts := make([]string, 0, len(rawSegs))

	for _, rawSeg := range rawSegs {
		if rawSeg == "" {
			continue
		}
		if len(segments) >= MaxDeltaSegments {
			break
		}
		parts := strings.Split(rawSeg, ";")
		primaryRaw := decodeToken(parts[0])
		if primaryRaw == "" {
			continue
		}

		isParam, inferred, key := ShouldAutoGeneralizeSegment(primaryRaw)
		kind := "static"
		if isParam {
			kind = "param"
		}
		if len(key) > 120 {
			key = clipRunes(key, 120)
		}

		matrix := make([]ObservedParam, 0, max(0, len(parts)-1))
		for i := 1; i < len(parts) && len(matrix) < MaxDeltaParams; i++ {
			blk := strings.TrimSpace(parts[i])
			if blk == "" {
				continue
			}
			if eq := strings.IndexByte(blk, '='); eq > 0 {
				name := clipRunes(decodeToken(blk[:eq]), 64)
				val := decodeToken(blk[eq+1:])
				if name == "" {
					continue
				}
				matrix = append(matrix, ObservedParam{
					Location: LocMatrix,
					Name:     name,
					Value:    val,
					Type:     InferValueType(val),
				})
			} else {
				val := decodeToken(blk)
				matrix = append(matrix, ObservedParam{
					Location: LocMatrixPos,
					Name:     fmt.Sprintf("semi[%d]", i),
					Value:    val,
					Type:     InferValueType(val),
				})
			}
		}

		segments = append(segments, TokenizedSegment{
			Kind:         kind,
			Key:          key,
			RawPrimary:   primaryRaw,
			InferredType: inferred,
			MatrixParams: matrix,
		})
		canonParts = append(canonParts, key)
	}

	canonicalPath := "/"
	if len(canonParts) > 0 {
		canonicalPath = "/" + strings.Join(canonParts, "/")
	}

	queryParams := parseQueryParams(rawQuery)
	return TokenizedURL{
		CanonicalPath: canonicalPath,
		Segments:      segments,
		QueryParams:   queryParams,
	}
}

func parseQueryParams(rawQuery string) []ObservedParam {
	rawQuery = strings.TrimPrefix(strings.TrimSpace(rawQuery), "?")
	if rawQuery == "" {
		return nil
	}
	pairs := strings.Split(rawQuery, "&")
	out := make([]ObservedParam, 0, min(len(pairs), MaxDeltaParams))
	for _, pair := range pairs {
		if pair == "" || len(out) >= MaxDeltaParams {
			continue
		}
		keyRaw, valRaw, hasEq := strings.Cut(pair, "=")
		name := clipRunes(decodeQueryToken(keyRaw), 64)
		if name == "" {
			continue
		}
		val := ""
		if hasEq {
			val = decodeQueryToken(valRaw)
		}
		out = append(out, ObservedParam{
			Location: LocQuery,
			Name:     name,
			Value:    val,
			Type:     InferValueType(val),
		})
	}
	return out
}

func decodeToken(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

func decodeQueryToken(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}
