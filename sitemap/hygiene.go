package sitemap

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// suspiciousSegments lists high-confidence scanner, exploit, backup, and probe
// path segments (lowercased) that must never be learned into the business sitemap.
var suspiciousSegments = map[string]struct{}{
	"wp-admin":                        {},
	"wp-login.php":                    {},
	"wp-content":                      {},
	"wp-includes":                     {},
	"wp-config.php":                   {},
	"xmlrpc.php":                      {},
	"xmlrpc":                          {},
	"phpmyadmin":                      {},
	"pma":                             {},
	"eval-stdin.php":                  {},
	"dompdf.php":                      {},
	"dompdf":                          {},
	"admin-ajax.php":                  {},
	"redirect.php":                    {},
	"rk.php":                          {},
	"pre_connect_check.php":           {},
	"login-x.php":                     {},
	"phpinfo.php":                     {},
	"shell.php":                       {},
	"cmd.php":                         {},
	"c99.php":                         {},
	"r57.php":                         {},
	"webshell.php":                    {},
	"console.php":                     {},
	"bitrix":                          {},
	"jmx-console":                     {},
	"web-console":                     {},
	"invoker":                         {},
	"jmxinvokerservlet":               {},
	"htmladaptor":                     {},
	"bsh.servlet.bshservlet":          {},
	"telerik.web.ui.dialoghandler.aspx": {},
	"dialoghandler.aspx":              {},
	"allitems.aspx":                   {},
	"handler.ashx":                    {},
	"routercfm.cfg":                   {},
	"verifycode.cgi":                  {},
	"programexport":                   {},
	"downloadcfg":                     {},
	"web-inf":                         {},
	"meta-inf":                        {},
	"cgi-bin":                         {},
	"uapi-cgi":                        {},
	"cfide":                           {},
	"actuator":                        {},
	"seeyon":                          {},
	"secureader":                      {},
	"rwservlet":                       {},
	"~iufo":                           {},
	"javax.faces.resource":            {},
	"javax.faces.resource.":           {},
	"boaform":                         {},
	"phpunit":                         {},
	"thinkphp":                        {},
	"struts":                          {},
	"solr":                            {},
	"autodiscover":                    {},
	"owa":                             {},
	"ecp":                             {},
	"serverinfo.jsp":                  {},
	"test123456.jsp":                  {},
	"readme.txt":                      {},
	"license.txt":                     {},
	"changelog.txt":                   {},
	"index.action":                    {},
	"internal-ops-canary":             {},
	"oast.me":                         {},
	"oast.pro":                        {},
	"interact.sh":                     {},
	"interactsh.com":                  {},
	"burpcollaborator":                {},
	"dnslog.cn":                       {},
	"ceye.io":                         {},
	"evil.example":                    {},
}

var suspiciousLeafExts = []string{
	".bak", ".old", ".orig", ".swp", ".swo", ".save",
	".sql", ".dump", ".tar", ".tgz", ".rar", ".7z",
	".log", ".ini", ".conf", ".cfg", ".env",
	".sh", ".bat", ".ps1", ".exe", ".dll",
	".class", ".war", ".jar", ".pem", ".key",
	".crt", ".p12", ".pfx", ".htpasswd", ".htaccess",
	".ashx", ".aspx",
}

var pathAttackSubstrings = []string{
	"union select",
	"etc/passwd",
	"etc/hosts",
	"etc/hostname",
	"proc/self",
	"proc/1/",
	"win.ini",
	"boot.ini",
	"jndi:",
	"ldap://",
	"rmi://",
	"<script",
	"javascript:",
	"onerror=",
	"onload=",
	"alert(",
	"sleep(",
	"benchmark(",
	"waitfor delay",
	"169.254.169.254",
	"100.100.100.200",
}

var paramValueAttackSubstrings = []string{
	"../",
	"..\\",
	"%2e%2e",
	"/etc/passwd",
	"/etc/hosts",
	"/etc/hostname",
	"/proc/",
	"win.ini",
	"boot.ini",
	"union select",
	"union all select",
	"' or ",
	"\" or ",
	" or 1=1",
	" and 1=1",
	"'--",
	"/*",
	"*/",
	"sleep(",
	"benchmark(",
	"waitfor delay",
	"sqlite_version",
	"group_concat",
	"information_schema",
	"extractvalue(",
	"updatexml(",
	"xp_cmdshell",
	"pg_sleep",
	"<script",
	"</script",
	"javascript:",
	"onerror=",
	"onload=",
	"onmouseover=",
	"onfocus=",
	"alert(",
	"prompt(",
	"confirm(",
	"document.domain",
	"document.cookie",
	"\"><",
	"'><",
	"@oast.",
	"oast.me",
	"oast.pro",
	"oast.live",
	"oast.site",
	"oast.online",
	"interact.sh",
	"interactsh.com",
	"burpcollaborator",
	"dnslog.cn",
	"ceye.io",
	"169.254.169.254",
	"100.100.100.200",
	"127.0.0.1:",
	"localhost:",
	"[::]:",
	"file://",
	"gopher://",
	"dict://",
	"${jndi:",
	"${",
	"#{",
	"{{",
	"$(",
	"`",
	";cat ",
	";id",
	";whoami",
	"|cat ",
	"|whoami",
	"&&",
	"inspectmbean",
	"ays_sccp_results_export_file",
	"likebtn_prx",
	"woocs_get_products_price_html",
	"remove_post_meta_condition",
	"mec_load_single_page",
}

func isPlaceholderSegment(seg string) bool {
	switch seg {
	case "{int}", "{timestamp}", "{uuid}", "{hash}", "{date}", "{param}":
		return true
	default:
		return false
	}
}

func hasControlOrInvalidUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == 0 {
			return true
		}
	}
	return false
}

func hasInjectionChars(s string) bool {
	return strings.ContainsAny(s, "<>\"'`\\|") ||
		strings.Contains(s, "${") ||
		strings.Contains(s, "#{") ||
		strings.Contains(s, "{{") ||
		strings.Contains(s, "}}") ||
		strings.Contains(s, "$(")
}

func hasSuspiciousLeafExt(lowerSeg string) bool {
	dot := strings.LastIndexByte(lowerSeg, '.')
	if dot <= 0 || dot == len(lowerSeg)-1 {
		return false
	}
	ext := lowerSeg[dot:]
	for _, bad := range suspiciousLeafExts {
		if ext == bad {
			return true
		}
	}
	return false
}

// IsSuspiciousSegment reports whether a single path segment (canonical or raw)
// contains traversal, control/binary garbage, injection syntax, or scanner artifacts.
func IsSuspiciousSegment(seg string) bool {
	if seg == "" || isPlaceholderSegment(seg) {
		return false
	}
	if len(seg) > 160 || hasControlOrInvalidUTF8(seg) || hasInjectionChars(seg) {
		return true
	}
	if strings.HasPrefix(seg, ".") || strings.Contains(seg, "..") {
		return true
	}
	lower := strings.ToLower(seg)
	if _, bad := suspiciousSegments[lower]; bad {
		return true
	}
	if hasSuspiciousLeafExt(lower) {
		return true
	}
	for _, marker := range pathAttackSubstrings {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// IsSuspiciousPath reports whether an observed or canonical URL path is malformed,
// traversal/injection tainted, or matches high-confidence vulnerability scanner probes.
func IsSuspiciousPath(rawPath string) bool {
	if rawPath == "" || len(rawPath) > MaxPathLen {
		return true
	}
	if q := strings.IndexByte(rawPath, '?'); q >= 0 {
		rawPath = rawPath[:q]
	}
	if rawPath == "" {
		return true
	}
	if hasControlOrInvalidUTF8(rawPath) || hasInjectionChars(rawPath) {
		return true
	}
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(lowerRaw, "%00") ||
		strings.Contains(lowerRaw, "%5c") ||
		strings.Contains(lowerRaw, "%3c") ||
		strings.Contains(lowerRaw, "%3e") ||
		strings.Contains(lowerRaw, "%22") ||
		strings.Contains(lowerRaw, "%27") ||
		strings.Contains(lowerRaw, "%2e%2e") {
		return true
	}
	for _, marker := range pathAttackSubstrings {
		if strings.Contains(lowerRaw, marker) {
			return true
		}
	}
	if decodedAll, err := url.PathUnescape(rawPath); err == nil {
		if hasControlOrInvalidUTF8(decodedAll) || hasInjectionChars(decodedAll) {
			return true
		}
		lowerDecoded := strings.ToLower(decodedAll)
		for _, marker := range pathAttackSubstrings {
			if strings.Contains(lowerDecoded, marker) {
				return true
			}
		}
	}

	rawSegs := strings.Split(rawPath, "/")
	for _, rawSeg := range rawSegs {
		if rawSeg == "" {
			continue
		}
		primary := rawSeg
		if semi := strings.IndexByte(primary, ';'); semi >= 0 {
			primary = primary[:semi]
		}
		if primary == "" {
			continue
		}
		if strings.HasPrefix(primary, ".") || strings.Contains(primary, "..") {
			return true
		}
		decoded := decodeToken(primary)
		if IsSuspiciousSegment(decoded) {
			return true
		}
	}
	return false
}

// IsSuspiciousParam reports whether a query or matrix parameter name/value appears to carry
// attack payloads, scanner action signatures, traversal, or control/binary garbage.
func IsSuspiciousParam(name, value string) bool {
	if name == "" || len(name) > 128 || hasControlOrInvalidUTF8(name) {
		return true
	}
	if strings.ContainsAny(name, " \t\r\n<>'\"`;\\(){}") || strings.Contains(name, "..") {
		return true
	}
	if value == "" {
		return false
	}
	if hasControlOrInvalidUTF8(value) {
		return true
	}
	check := func(s string) bool {
		if hasControlOrInvalidUTF8(s) {
			return true
		}
		lower := strings.ToLower(s)
		for _, marker := range paramValueAttackSubstrings {
			if strings.Contains(lower, marker) {
				return true
			}
		}
		return false
	}
	if check(value) {
		return true
	}
	if strings.ContainsRune(value, '%') {
		if decoded, err := url.QueryUnescape(value); err == nil && check(decoded) {
			return true
		}
	}
	return false
}
