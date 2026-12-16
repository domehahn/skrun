package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
)

var Version = "dev"

func main() {
	if err := runCLI(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func runCLI(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "version":
		fmt.Println(Version)
		return nil
	case "hash":
		return hashCmd(args[1:])
	case "policy":
		return policyCmd(args[1:])
	case "receipt":
		return receiptCmd(args[1:])
	case "exec":
		return execCmd(args[1:])
	case "doctor":
		return doctorCmd(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func usage() error {
	fmt.Println("skrun - policy-bound agent skill runtime\n\ncommands: version, hash, policy validate, receipt verify, exec, doctor")
	return nil
}
func hashCmd(args []string) error {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	dir := fs.String("artifact-dir", "", "artifact directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--artifact-dir is required")
	}
	d, err := artifact.DigestDirectory(*dir)
	if err != nil {
		return err
	}
	fmt.Println(d)
	return nil
}
func policyCmd(args []string) error {
	if len(args) == 0 || args[0] != "validate" {
		return errors.New("usage: skrun policy validate --policy <file>")
	}
	fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
	p := fs.String("policy", "", "runtime policy or skgate decision JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *p == "" {
		return errors.New("--policy is required")
	}
	pol, err := policy.Load(*p)
	if err != nil {
		return err
	}
	fmt.Printf("runtime policy valid for %s\n", pol.ArtifactDigest)
	return nil
}
func receiptCmd(args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("usage: skrun receipt verify --receipt <file> --key <hex_pubkey>")
	}
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	rcPath := fs.String("receipt", "", "receipt file to verify")
	pubKeyHex := fs.String("key", "", "Ed25519 public key in hex format")
	mode := fs.String("mode", "production", "receipt mode to accept: production (a receipt with no mode member, also development runs) or evaluation (mode \"evaluation\", from exec --evaluation)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *rcPath == "" || *pubKeyHex == "" {
		return errors.New("--receipt and --key are required")
	}
	b, err := os.ReadFile(*rcPath)
	if err != nil {
		return err
	}
	var rc receipt.Receipt
	if err := json.Unmarshal(b, &rc); err != nil {
		return fmt.Errorf("failed to parse receipt JSON: %w", err)
	}
	pubBytes, err := hex.DecodeString(*pubKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key hex string")
	}
	switch {
	case *mode != "production" && *mode != "evaluation":
		return errors.New("--mode must be production or evaluation")
	case *mode == "production" && rc.Mode != "":
		return fmt.Errorf("this is a %q mode receipt, not the receipt of a production execution (use --mode evaluation to verify it as an evaluation receipt)", rc.Mode)
	case *mode == "evaluation" && rc.Mode != receipt.ModeEvaluation:
		return errors.New("this receipt is not an evaluation receipt")
	}
	if err := rc.Verify(ed25519.PublicKey(pubBytes)); err != nil {
		return fmt.Errorf("receipt verification failed: %w", err)
	}
	fmt.Printf("receipt signature valid: execution_id=%s\n", rc.ExecutionID)
	return nil
}
func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	prod := fs.Bool("production", false, "check production backend")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("os=%s arch=%s\n", runtime.GOOS, runtime.GOARCH)
	if *prod {
		switch runtime.GOOS {
		case "linux":
			p, err := exec.LookPath("bwrap")
			if err != nil {
				return fmt.Errorf("bubblewrap required: %w", err)
			}
			abs, _ := filepath.Abs(p)
			fmt.Println("bubblewrap=", abs)
		case "darwin":
			p, err := exec.LookPath("sandbox-exec")
			if err != nil {
				p = "/usr/bin/sandbox-exec"
				if _, err := os.Stat(p); err != nil {
					return fmt.Errorf("sandbox-exec required on macOS: %w", err)
				}
			}
			fmt.Println("sandbox-exec=", p)
		case "windows":
			return fmt.Errorf("windows AppContainer sandbox backend is not yet implemented; refusing insecure fallback")
		default:
			return fmt.Errorf("production backend unavailable on %s", runtime.GOOS)
		}
	}
	fmt.Println("doctor: PASS")
	return nil
}
