package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/hiiamyash/adrewind/internal/directory"
	"github.com/hiiamyash/adrewind/internal/journal"
	"github.com/hiiamyash/adrewind/internal/ntlm"
	"github.com/hiiamyash/adrewind/internal/proxy"
	"github.com/hiiamyash/adrewind/internal/report"
	"github.com/hiiamyash/adrewind/internal/rollback"
)

// openJournal opens the journal at path, with a key if one is configured.
func openJournal(path, keyFile string, operator string) (*journal.Journal, error) {
	var opts []journal.Option
	if operator != "" {
		opts = append(opts, journal.WithOperator(operator))
	}
	if keyFile != "" {
		key, err := journal.ReadKeyFile(keyFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, journal.WithKey(key))
	}
	return journal.Open(path, opts...)
}

// dirFlags adds the connection flags shared by proxy and undo.
type dirFlags struct {
	url      string
	domain   string
	user     string
	pass     string
	passEnv  string
	ntHash   string
	startTLS bool
	insecure bool
}

func (d *dirFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&d.url, "dc", "", "domain controller URL, e.g. ldap://10.0.0.1:389 or ldaps://dc.lab:636")
	fs.StringVar(&d.domain, "domain", "", "AD domain for an NTLM bind (enables NTLM); empty uses a simple bind")
	fs.StringVar(&d.user, "user", "", "bind username (UPN, DOMAIN\\user, or a DN for simple bind)")
	fs.StringVar(&d.pass, "password", "", "bind password (prefer -password-env)")
	fs.StringVar(&d.passEnv, "password-env", "", "name of an environment variable holding the bind password")
	fs.StringVar(&d.ntHash, "nt-hash", "", "NT hash for an NTLM pass-the-hash bind (needs -domain)")
	fs.BoolVar(&d.startTLS, "starttls", false, "upgrade an ldap:// connection with StartTLS before binding")
	fs.BoolVar(&d.insecure, "insecure", false, "skip TLS certificate verification (lab DCs with self-signed certs)")
}

func (d *dirFlags) config() directory.Config {
	pass := d.pass
	if d.passEnv != "" {
		pass = os.Getenv(d.passEnv)
	}
	return directory.Config{
		URL: d.url, Domain: d.domain, Username: d.user, Password: pass,
		NTHash: d.ntHash, StartTLS: d.startTLS, Insecure: d.insecure,
	}
}

func (d *dirFlags) connect() (directory.Directory, error) {
	if d.url == "" {
		return nil, fmt.Errorf("%w: -dc is required", errUsage)
	}
	return directory.Connect(d.config())
}

// buildSealCreds turns the seal flags into ntlm.Creds, or nil when none are
// set. A password (flag or env) takes precedence over an NT hash.
func buildSealCreds(pass, passEnv, hash string) (*ntlm.Creds, error) {
	if passEnv != "" {
		pass = os.Getenv(passEnv)
	}
	switch {
	case pass != "":
		c := ntlm.CredsFromPassword(pass)
		return &c, nil
	case hash != "":
		raw, err := hex.DecodeString(strings.TrimSpace(hash))
		if err != nil || len(raw) != 16 {
			return nil, fmt.Errorf("%w: -seal-nt-hash must be 32 hex characters (16 bytes)", errUsage)
		}
		var h [16]byte
		copy(h[:], raw)
		c := ntlm.CredsFromNTHash(h)
		return &c, nil
	}
	return nil, nil
}

func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:389", "local address to accept LDAP tools on")
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file to encrypt the journal (see `adrewind keygen`)")
	operator := fs.String("operator", "", "operator name, stamped on each change")
	client := fs.String("client", "", "label for the attack tool/source (default: operator)")
	noCapture := fs.Bool("no-capture", false, "do not open a capture connection (changes cannot be rolled back)")
	sealPass := fs.String("seal-password", "", "bind account's password, to decrypt NTLM sign/seal traffic (prefer -seal-password-env)")
	sealPassEnv := fs.String("seal-password-env", "", "env var holding the bind account's password for NTLM seal decryption")
	sealHash := fs.String("seal-nt-hash", "", "bind account's NT hash (32 hex) to decrypt NTLM sign/seal traffic")
	var df dirFlags
	df.register(fs)
	if err := parse(fs, args); err != nil {
		return err
	}

	sealCreds, err := buildSealCreds(*sealPass, *sealPassEnv, *sealHash)
	if err != nil {
		return err
	}

	j, err := openJournal(*jpath, *keyFile, *operator)
	if err != nil {
		return err
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05")+" "+format+"\n", a...)
	}

	var capture directory.Directory
	if !*noCapture {
		if df.url == "" {
			return fmt.Errorf("%w: -dc is required for before-image capture (or pass -no-capture)", errUsage)
		}
		capture, err = directory.Connect(df.config())
		if err != nil {
			return fmt.Errorf("capture connection: %w", err)
		}
		defer capture.Close()
		logf("capture connection to %s is up", df.url)
	}
	cl := *client
	if cl == "" {
		cl = *operator
	}

	target := df.url
	if target == "" {
		return fmt.Errorf("%w: -dc is required as the forward target", errUsage)
	}
	p := &proxy.Proxy{
		Listen: *listen, Target: target, Journal: j,
		Capture: capture, Client: cl, SealCreds: sealCreds, Logf: logf,
	}
	if err := p.Start(); err != nil {
		return err
	}
	if sealCreds != nil {
		logf("NTLM sign/seal decryption enabled for the bind account")
	} else {
		logf("NTLM sign/seal decryption OFF; signed connections will be tunnelled uncaptured (see -seal-password)")
	}
	logf("ADRewind proxy listening on %s, forwarding to %s", p.Addr(), target)
	logf("journal: %s   (Ctrl-C to stop)", j.Path())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	errc := make(chan error, 1)
	go func() { errc <- p.Serve() }()
	select {
	case <-sig:
		logf("shutting down")
		return p.Close()
	case err := <-errc:
		return err
	}
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	openOnly := fs.Bool("open", false, "show only changes that still need rollback")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parse(fs, args); err != nil {
		return err
	}
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	if *openOnly {
		var open []journal.Change
		for _, c := range changes {
			if c.NeedsRollback() {
				open = append(open, c)
			}
		}
		changes = open
	}
	if *asJSON {
		return writeJSON(changes)
	}
	if len(changes) == 0 {
		fmt.Println("no changes recorded")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CHANGE\tSTATUS\tOP\tTECHNIQUE\tDN")
	for _, c := range changes {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.ChangeID, c.Status, c.Op, short(c.Technique, 32), short(c.DN, 48))
	}
	return w.Flush()
}

func cmdShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: show <change-id>", errUsage)
	}
	id := fs.Arg(0)
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	for _, c := range changes {
		if c.ChangeID != id {
			continue
		}
		fmt.Printf("Change:    %s\n", c.ChangeID)
		fmt.Printf("Status:    %s\n", c.Status)
		fmt.Printf("Operation: %s\n", c.Op)
		fmt.Printf("DN:        %s\n", c.DN)
		fmt.Printf("Technique: %s", c.Technique)
		if c.Attack != "" {
			fmt.Printf("  (ATT&CK %s)", c.Attack)
		}
		fmt.Println()
		fmt.Printf("Time:      %s\n", c.Time.Format(time.RFC3339))
		if c.Operator != "" {
			fmt.Printf("Operator:  %s\n", c.Operator)
		}
		if c.NewRDN != "" {
			fmt.Printf("New RDN:   %s (deleteOldRDN=%v)\n", c.NewRDN, c.DeleteOldRDN)
		}
		if c.NewSuperior != "" {
			fmt.Printf("New super: %s\n", c.NewSuperior)
		}
		if len(c.Changes) > 0 {
			fmt.Println("Changes:")
			for _, m := range c.Changes {
				fmt.Printf("  %-8s %s = %s\n", m.Op, m.Attr, previewVals(m.Values))
			}
		}
		fmt.Println("Before-image:")
		if c.Before == nil {
			fmt.Println("  (none)")
		} else {
			fmt.Printf("  captured: %v   object existed: %v\n", c.Before.Captured, c.Before.Existed)
			if c.Before.Error != "" {
				fmt.Printf("  error: %s\n", c.Before.Error)
			}
			keys := make([]string, 0, len(c.Before.Attrs))
			for k := range c.Before.Attrs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("  %s = %s\n", k, previewVals(c.Before.Attrs[k]))
			}
		}
		if c.RevertDetail != "" {
			fmt.Printf("Rollback:  %s\n", c.RevertDetail)
		}
		return nil
	}
	return fmt.Errorf("no change with ID %s", id)
}

func cmdUndo(args []string) error {
	fs := flag.NewFlagSet("undo", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	dry := fs.Bool("dry-run", false, "show the plan without changing anything")
	force := fs.Bool("force", false, "restore even attributes that changed again after the attack write")
	yes := fs.Bool("yes", false, "do not prompt for confirmation")
	var df dirFlags
	df.register(fs)
	if err := parse(fs, args); err != nil {
		return err
	}
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	dir, err := df.connect()
	if err != nil {
		return err
	}
	defer dir.Close()

	opts := rollback.Options{IDs: fs.Args(), DryRun: *dry, Force: *force}
	if !*dry && !*yes {
		open, _ := countOpen(j, opts.IDs)
		fmt.Printf("About to roll back %d change(s) against %s.\n", open, df.url)
		if !confirm("Proceed?") {
			return fmt.Errorf("aborted")
		}
	}
	results, err := rollback.Undo(dir, j, opts)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		fmt.Println("nothing to roll back")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CHANGE\tOUTCOME\tDN\tDETAIL")
	var bad int
	for _, r := range results {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.ChangeID, r.Outcome, short(r.DN, 40), r.Detail)
		switch r.Outcome {
		case rollback.OutcomeReverted, rollback.OutcomeAlready, rollback.OutcomePlanned:
		default:
			bad++
		}
	}
	w.Flush()
	if bad > 0 {
		return fmt.Errorf("%d change(s) not cleanly rolled back; see the detail above", bad)
	}
	return nil
}

func cmdAccept(args []string) error {
	fs := flag.NewFlagSet("accept", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	reason := fs.String("reason", "", "why the change is left in place (required)")
	operator := fs.String("operator", "", "operator recording the acceptance")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: accept -reason \"...\" <change-id>", errUsage)
	}
	j, err := openJournal(*jpath, *keyFile, *operator)
	if err != nil {
		return err
	}
	if err := rollback.Accept(j, fs.Arg(0), *reason); err != nil {
		return err
	}
	fmt.Printf("%s accepted\n", fs.Arg(0))
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	if err := parse(fs, args); err != nil {
		return err
	}
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	if err := j.Verify(); err != nil {
		return fmt.Errorf("journal INTACT check FAILED: %w", err)
	}
	recs, _ := j.ReadAll()
	fmt.Printf("journal intact: %d record(s), hash chain verified\n", len(recs))
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	if err := parse(fs, args); err != nil {
		return err
	}
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, c := range changes {
		counts[c.Status]++
	}
	open := counts[journal.StatusApplied] + counts[journal.StatusRevertFailed] + counts[journal.StatusPending]
	fmt.Printf("%d change(s): %d open, %d reverted, %d accepted, %d rejected by DC\n",
		len(changes), open, counts[journal.StatusReverted], counts[journal.StatusAccepted], counts[journal.StatusRejected])
	if open > 0 {
		fmt.Println("NOT CLEAN: open changes remain. Run `adrewind undo`.")
		os.Exit(3)
	}
	fmt.Println("CLEAN: nothing left to roll back.")
	return nil
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	jpath := fs.String("journal", "adrewind.jsonl", "journal file path")
	keyFile := fs.String("key", "", "key file, if the journal is encrypted")
	format := fs.String("format", "text", "report format: text, md or json")
	out := fs.String("out", "", "write to this file instead of stdout")
	client := fs.String("engagement", "", "engagement or client name, shown in the header")
	if err := parse(fs, args); err != nil {
		return err
	}
	j, err := openJournal(*jpath, *keyFile, "")
	if err != nil {
		return err
	}
	changes, err := j.Changes()
	if err != nil {
		return err
	}
	intact := j.Verify() == nil
	data, err := report.Render(*format, report.Input{
		Engagement: *client, Changes: changes, JournalIntact: intact, Generated: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s\n", *out)
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "adrewind.key", "key file path to create")
	if err := parse(fs, args); err != nil {
		return err
	}
	key, err := journal.GenerateKey()
	if err != nil {
		return err
	}
	if err := journal.WriteKeyFile(*out, key); err != nil {
		return err
	}
	fmt.Printf("wrote %s (keep it safe; without it the journal cannot be read)\n", *out)
	return nil
}

// --- helpers ---

func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func previewVals(vals []string) string {
	var out []string
	for _, v := range vals {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			out = append(out, v)
			continue
		}
		out = append(out, previewBytes(b))
	}
	if len(out) == 0 {
		return "(empty)"
	}
	return strings.Join(out, ", ")
}

func previewBytes(b []byte) string {
	printable := true
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			printable = false
			break
		}
	}
	if printable && len(b) <= 256 {
		return string(b)
	}
	s := base64.StdEncoding.EncodeToString(b)
	return fmt.Sprintf("<%d bytes> %s", len(b), short(s, 40))
}

func countOpen(j *journal.Journal, ids []string) (int, error) {
	changes, err := j.Changes()
	if err != nil {
		return 0, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	n := 0
	for _, c := range changes {
		if len(want) > 0 && !want[c.ChangeID] {
			continue
		}
		if c.NeedsRollback() {
			n++
		}
	}
	return n, nil
}

func confirm(prompt string) bool {
	fmt.Printf("%s [y/N] ", prompt)
	var ans string
	fmt.Scanln(&ans)
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "y" || ans == "yes"
}
