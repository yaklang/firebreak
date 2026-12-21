package discovery

import "strings"

// Catalog is deliberately explicit about parsing support. Recognizing a runtime
// does not imply it is a web server, or that its configuration is understood.
type EngineInfo struct {
	Engine        string `json:"engine"`
	Category      string `json:"category"`
	ConfigSupport string `json:"configSupport"`
}

func Engines() []EngineInfo {
	var result []EngineInfo
	for _, group := range []struct{ names, category, support string }{
		{"nginx apache caddy haproxy traefik envoy iis", "gateway", "static-sites"},
		{"tomcat", "application", "static-sites"},
		{"lighttpd litespeed unit varnish squid kong apisix hitch h2o cherokee angie", "gateway", "candidate"},
		{"jetty wildfly glassfish weblogic websphere spring-boot java node bun deno go yaklang gunicorn uvicorn hypercorn uwsgi daphne python php-fpm php puma unicorn passenger ruby dotnet", "application", "runtime"},
		{"mysql mariadb postgresql redis mongodb memcached elasticsearch opensearch cockroachdb clickhouse rabbitmq kafka minio", "data-service", "runtime"},
		{"docker podman containerd", "container-runtime", "runtime"},
		{"unknown", "unclassified", "listener"},
	} {
		for _, name := range strings.Fields(group.names) {
			result = append(result, EngineInfo{name, group.category, group.support})
		}
	}
	return result
}

func engineInfo(engine string) EngineInfo {
	for _, e := range Engines() {
		if e.Engine == engine {
			return e
		}
	}
	return EngineInfo{engine, "unclassified", "candidate"}
}

var executableEngines = map[string]string{
	"nginx": "nginx", "openresty": "nginx", "tengine": "nginx", "apache2": "apache", "httpd": "apache", "apachectl": "apache", "apache2ctl": "apache",
	"caddy": "caddy", "haproxy": "haproxy", "traefik": "traefik", "envoy": "envoy", "w3wp": "iis", "iisexpress": "iis",
	"lighttpd": "lighttpd", "lshttpd": "litespeed", "litespeed": "litespeed", "openlitespeed": "litespeed", "unitd": "unit", "varnishd": "varnish", "squid": "squid", "kong": "kong", "apisix": "apisix", "hitch": "hitch", "h2o": "h2o", "cherokee": "cherokee", "angie": "angie",
	"java": "java", "javaw": "java", "node": "node", "nodejs": "node", "bun": "bun", "deno": "deno",
	"go":  "go",
	"yak": "yaklang", "yaklang": "yaklang",
	"gunicorn": "gunicorn", "uvicorn": "uvicorn", "hypercorn": "hypercorn", "uwsgi": "uwsgi", "daphne": "daphne",
	"python": "python", "python3": "python", "python2": "python", "php-fpm": "php-fpm", "php": "php",
	"puma": "puma", "unicorn": "unicorn", "passenger": "passenger", "ruby": "ruby", "dotnet": "dotnet",
	"mysqld": "mysql", "mariadbd": "mariadb", "postgres": "postgresql", "postmaster": "postgresql", "redis-server": "redis", "mongod": "mongodb", "mongos": "mongodb", "memcached": "memcached",
	"elasticsearch": "elasticsearch", "opensearch": "opensearch", "cockroach": "cockroachdb", "clickhouse-server": "clickhouse", "rabbitmq-server": "rabbitmq", "kafka-server-start": "kafka", "minio": "minio",
	"dockerd": "docker", "podman": "podman", "containerd": "containerd",
}

func identifyProcess(p Process) string {
	engine := p.DetectedEngine
	// Darwin exposes Nginx's rewritten process title as the process name and
	// may truncate it to 16 bytes. Recognize that title before deciding whether
	// to read the executable and full startup arguments.
	name := strings.ToLower(p.Name)
	for _, role := range []string{"master", "worker", "cache manager", "cache loader"} {
		if strings.HasPrefix(name, "nginx: "+role) || len(name) >= 14 && strings.HasPrefix("nginx: "+role+" process", name) {
			engine = "nginx"
			break
		}
	}
	for _, name := range []string{executableBase(p.Executable), executableBase(p.Name)} {
		if e := executableEngines[name]; e != "" {
			engine = e
			break
		}
		// Distribution version suffixes, not arbitrary substring matches.
		for _, prefix := range []string{"python3.", "python2.", "php-fpm"} {
			if strings.HasPrefix(name, prefix) && numericVersion(strings.TrimPrefix(name, prefix)) {
				if strings.HasPrefix(prefix, "python") {
					engine = "python"
				} else {
					engine = "php-fpm"
				}
			}
		}
	}
	for _, arg := range p.Args {
		base := executableBase(arg)
		if engine == "python" {
			for _, module := range []string{"gunicorn", "uvicorn", "hypercorn", "daphne", "uwsgi"} {
				if arg == module || base == module || base == module+".py" {
					return module
				}
			}
		}
		if engine == "java" {
			switch {
			case arg == "org.apache.catalina.startup.Bootstrap", strings.HasPrefix(arg, "-Dcatalina.base="):
				return "tomcat"
			case arg == "org.eclipse.jetty.start.Main", strings.HasPrefix(arg, "-Djetty.home="):
				return "jetty"
			case arg == "org.jboss.as.standalone", strings.HasPrefix(arg, "-Djboss.home.dir="):
				return "wildfly"
			case arg == "com.sun.enterprise.glassfish.bootstrap.ASMain":
				return "glassfish"
			case arg == "weblogic.Server":
				return "weblogic"
			case arg == "com.ibm.ws.runtime.WsServer":
				return "websphere"
			case strings.HasPrefix(arg, "org.springframework.boot.loader."):
				return "spring-boot"
			case arg == "org.elasticsearch.bootstrap.Elasticsearch":
				return "elasticsearch"
			case arg == "org.opensearch.bootstrap.OpenSearch":
				return "opensearch"
			case arg == "kafka.Kafka":
				return "kafka"
			}
		}
	}
	return engine
}

func numericVersion(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func configFlag(engine string) string {
	switch engine {
	case "nginx", "angie":
		return "-c"
	case "apache", "haproxy", "lighttpd":
		return "-f"
	case "caddy":
		return "--config"
	case "traefik":
		return "--configFile"
	case "envoy":
		return "--config-path"
	case "iis":
		return "/config:"
	}
	return ""
}

// longArgument does not treat --configuration as --config.
func longArgument(args []string, key string) string {
	for i, a := range args {
		if a == key && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, key+"=") {
			return strings.TrimPrefix(a, key+"=")
		}
		if strings.HasSuffix(key, ":") && strings.HasPrefix(a, key) {
			return strings.TrimPrefix(a, key)
		}
	}
	return ""
}
