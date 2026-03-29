package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xinfay/cisc468-go/internal/cli"
)

func main() {
	home, _ := os.UserHomeDir()
	defaultDir := filepath.Join(home, ".cisc468")

	dataDir := flag.String("data-dir", defaultDir, "data directory")
	port := flag.Int("port", 0, "listen port (0 = random)")
	outPath := flag.String("out", "", "output path for request-file")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: cisc468 [flags] <command> [args...]")
		fmt.Fprintln(os.Stderr, "Commands: serve, discover, add-contact, list-contacts, verify-contact, share, unshare, list-files, request-file, rotate-key")
		os.Exit(1)
	}

	cmd := args[0]

	app, err := cli.Init(*dataDir, *port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init: %v\n", err)
		os.Exit(1)
	}

	switch cmd {
	case "serve":
		err = app.CmdServe()
	case "discover":
		err = app.CmdDiscover()
	case "add-contact":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 add-contact <host:port>")
			os.Exit(1)
		}
		err = app.CmdAddContact(args[1])
	case "list-contacts":
		app.CmdListContacts()
	case "verify-contact":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 verify-contact <fingerprint>")
			os.Exit(1)
		}
		err = app.CmdVerifyContact(args[1])
	case "share":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 share <path>")
			os.Exit(1)
		}
		err = app.CmdShare(args[1])
	case "unshare":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 unshare <file_id>")
			os.Exit(1)
		}
		err = app.CmdUnshare(args[1])
	case "list-files":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 list-files <host:port>")
			os.Exit(1)
		}
		err = app.CmdListFiles(args[1])
	case "request-file":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: cisc468 request-file <host:port> <file_id> [--out <path>]")
			os.Exit(1)
		}
		err = app.CmdRequestFile(args[1], args[2], *outPath)
	case "rotate-key":
		err = app.CmdRotateKey()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
