// Command cipher shares files between two computers on the same local network.
//
// Stage 1 only wires up flags and checks that an identity can be created; the
// send/receive commands arrive in stage 2 and the UI in stage 5.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// version is overwritten at build time by CI: -ldflags "-X main.version=...".
var version = "dev"

func main() {
	name := flag.String("name", "", "display name shown to the other device (random if empty)")
	port := flag.Int("port", 0, "UDP port to listen on (0 = any free port)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("cipher", version)
		return
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "cipher: --port must be between 0 and 65535")
		os.Exit(2)
	}

	if _, err := transport.NewIdentity(); err != nil {
		fmt.Fprintln(os.Stderr, "cipher:", err)
		os.Exit(1)
	}
	fmt.Printf("cipher %s: foundation build (name=%q port=%d). Transfers arrive in stage 2.\n",
		version, *name, *port)
}
