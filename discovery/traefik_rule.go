package discovery

import (
	"errors"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"strconv"
)

// Traefik's matcher expressions use Go string literals, calls and boolean
// operators. Parse their AST; do not search for "Host(" inside quoted values.
// A negated Host is an exclusion, not an exposed hostname.
func parseTraefikRule(rule string) (hosts []string, dynamic bool, err error) {
	if rule == "" {
		return nil, false, errors.New("empty rule")
	}
	expr, err := parser.ParseExpr(rule)
	if err != nil {
		return nil, false, errors.New("invalid matcher expression")
	}
	var walk func(ast.Expr, bool, int) error
	walk = func(expr ast.Expr, negative bool, depth int) error {
		if depth > 32 {
			return errors.New("matcher nesting limit exceeded")
		}
		switch e := expr.(type) {
		case *ast.ParenExpr:
			return walk(e.X, negative, depth+1)
		case *ast.UnaryExpr:
			if e.Op != gotoken.NOT {
				return errors.New("unsupported unary operator")
			}
			return walk(e.X, !negative, depth+1)
		case *ast.BinaryExpr:
			if e.Op != gotoken.LAND && e.Op != gotoken.LOR {
				return errors.New("unsupported boolean operator")
			}
			if err := walk(e.X, negative, depth+1); err != nil {
				return err
			}
			return walk(e.Y, negative, depth+1)
		case *ast.CallExpr:
			name, ok := e.Fun.(*ast.Ident)
			if !ok || e.Ellipsis.IsValid() {
				return errors.New("expected matcher name")
			}
			var args []string
			for _, arg := range e.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != gotoken.STRING {
					return errors.New("matcher arguments must be string literals")
				}
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					return errors.New("invalid matcher string")
				}
				args = append(args, s)
			}
			if name.Name == "Host" {
				if len(args) == 0 {
					return errors.New("Host requires a name")
				}
				if !negative {
					for _, host := range args {
						hosts = appendUnique(hosts, host)
					}
				}
			}
			if name.Name == "HostRegexp" {
				dynamic = true
			}
			return nil
		default:
			return errors.New("unsupported matcher expression")
		}
	}
	if err = walk(expr, false, 0); err != nil {
		return nil, false, err
	}
	return hosts, dynamic, nil
}

func literalHosts(rule string) []string {
	hosts, _, err := parseTraefikRule(rule)
	if err != nil {
		return nil
	}
	return hosts
}
