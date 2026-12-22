// A minimal local integration. Start a local origin on 127.0.0.1:3000 first.
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/gateway"
)

func main() {
	handler, err := gateway.New(contracts.Policy{Site: "demo.test", Mode: contracts.WAF, Origin: "http://127.0.0.1:3000"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer handler.Close()
	server := http.Server{Addr: "127.0.0.1:8080", Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		log.Print(err)
	}
}
