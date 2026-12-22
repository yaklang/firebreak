package discovery

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

func TestHostCollectorRecognizesArbitrarilyNamedGoListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snapshot, err := (HostCollector{NoServices: true, NoContainers: true}).Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, process := range snapshot.Processes {
		if process.PID == int32(os.Getpid()) {
			if identifyProcess(process) != "go" {
				t.Fatalf("Go test executable was not recognized: %+v", process)
			}
			return
		}
	}
	t.Fatal("listening process disappeared from inventory")
}

func TestNginxTitleWithDarwinAuxiliaryArguments(t *testing.T) {
	args, _ := resolvedStartupArgs(Process{Args: []string{"nginx: master process /usr/sbin/nginx -p /example/ -c /example/nginx.conf", "ptr_munge=", "executable_file=0x1"}})
	if argument(args, "-c") != "/example/nginx.conf" || argument(args, "-p") != "/example/" {
		t.Fatalf("startup command lost: %q", args)
	}
	for _, arg := range args {
		if arg == "ptr_munge=" {
			t.Fatal("auxiliary metadata became a startup argument")
		}
	}
}

func TestNginxDarwinProcessTitle(t *testing.T) {
	for _, name := range []string{"nginx: master pr", "nginx: worker pr", "nginx: master process"} {
		if got := identifyProcess(Process{Name: name}); got != "nginx" {
			t.Fatalf("%q identified as %q", name, got)
		}
	}
	if got := identifyProcess(Process{Name: "fake-nginx: master pr"}); got != "" {
		t.Fatal("unrelated process matched")
	}
}

func TestConditionalRoutesStillReportVerifiedListenerOwnership(t *testing.T) {
	report := &Report{RuntimeCollected: true, Servers: []Server{{ID: "nginx", Processes: []Process{{PID: 924, Name: "nginx"}}}}, Sites: []Site{{ServerID: "nginx", Conditions: []string{"if (conditional route)"}, Bindings: []Binding{{Transport: "tcp", Address: "0.0.0.0", Port: 80}, {Transport: "tcp", Address: "::", Port: 443, TLS: true}}}}, Listeners: []Listener{{Address: "0.0.0.0", Port: 80, PID: 924}, {Address: "::", Port: 443, PID: 924}}}
	correlate(report, Snapshot{Processes: []Process{{PID: 924, Name: "nginx"}}})
	if report.Sites[0].Runtime != "conditional" || len(report.Sites[0].ObservedPIDs) != 1 || report.Sites[0].ObservedPIDs[0] != 924 {
		t.Fatalf("conditional route hid real sockets: %+v", report.Sites[0])
	}
	report.Sites[0].ObservedPIDs = nil
	report.Listeners[0].PID = 999
	report.Listeners[1].PID = 999
	correlate(report, Snapshot{Processes: []Process{{PID: 924, Name: "nginx"}}})
	if len(report.Sites[0].ObservedPIDs) != 0 {
		t.Fatal("a foreign process was accepted as the listener owner")
	}
}
