// Command adrewind is an LDAP proxy that records every Active Directory
// write an attack tool makes, with the value it overwrote, and can later
// undo those writes and prove each one is undone by reading it back.
//
// WARNING: run it only against directories you are authorised to test.
// Rollback restores directory state; it cannot revoke credentials, tickets
// or certificates an attack already obtained.
package main

import (
	"errors"
	"fmt"
	"os"
)

var version = "0.1.0"

type command struct {
	name    string
	summary string
	run     func(args []string) error
}

func commands() []command {
	return []command{
		{"proxy", "run the intercepting LDAP proxy", cmdProxy},
		{"list", "list recorded changes and their status", cmdList},
		{"show", "show one change in full, including its before-image", cmdShow},
		{"undo", "roll back changes and verify each by reading it back", cmdUndo},
		{"accept", "record that a change is left in place on purpose", cmdAccept},
		{"verify", "check the journal's hash chain is intact", cmdVerify},
		{"report", "write an engagement report (text, Markdown or JSON)", cmdReport},
		{"status", "one-line summary: how many changes are still open", cmdStatus},
		{"keygen", "create a key file for encrypting a journal", cmdKeygen},
		{"selftest", "run a built-in proxy+rollback check on a local mock DC", cmdSelftest},
		{"version", "print the version", cmdVersion},
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	name := os.Args[1]
	if name == "-h" || name == "--help" || name == "help" {
		usage()
		return
	}
	for _, c := range commands() {
		if c.name == name {
			if err := c.run(os.Args[2:]); err != nil {
				if errors.Is(err, errUsage) {
					os.Exit(2)
				}
				fmt.Fprintln(os.Stderr, "adrewind: "+err.Error())
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintf(os.Stderr, "adrewind: unknown command %q\n\n", name)
	usage()
	os.Exit(2)
}

var errUsage = errors.New("usage")

func usage() {
	fmt.Fprintf(os.Stderr, `adrewind %s - record and undo Active Directory attack changes

Usage:
  adrewind <command> [flags]

Commands:
`, version)
	for _, c := range commands() {
		fmt.Fprintf(os.Stderr, "  %-9s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(os.Stderr, "\nRun \"adrewind <command> -h\" for a command's flags.\n")
}

func cmdVersion([]string) error {
	fmt.Println("adrewind " + version)
	return nil
}
