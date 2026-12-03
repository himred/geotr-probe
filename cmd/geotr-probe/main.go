package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

var Version = "0.1.3"

func usage() {
	fmt.Fprintf(os.Stderr, "geotr-probe %s\n\nUsage:\n"+
		"  geotr-probe run                               probe daemon (default when GEOTR_KEY is set)\n"+
		"  geotr-probe [trace] [-4|-6] [-c n] <target>   one traceroute, JSON lines on stdout\n"+
		"  geotr-probe version\n\n"+
		"Environment (daemon): GEOTR_KEY or GEOTR_KEY_FILE, GEOTR_HUB, GEOTR_WORKERS (1-4), GEOTR_PACE_MS\n", Version)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		if os.Getenv("GEOTR_KEY") == "" && os.Getenv("GEOTR_KEY_FILE") == "" {
			usage()
		}
		os.Args = append(os.Args, "run") // image Docker : lancee sans argument
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "version", "trace", "run", "help", "-h", "--help":
	default:
		// sans commande : traceroute ("geotr-probe www.free.fr", "geotr-probe -6 host")
		cmd, args = "trace", os.Args[1:]
	}
	switch cmd {
	case "version":
		fmt.Println(Version)
	case "run":
		log.SetFlags(log.Ldate | log.Ltime | log.LUTC)
		if err := runDaemon(ctx); err != nil {
			log.Fatal(err)
		}
	case "trace":
		fs := flag.NewFlagSet("trace", flag.ExitOnError)
		v4 := fs.Bool("4", false, "IPv4 only")
		v6 := fs.Bool("6", false, "IPv6 only")
		count := fs.Int("c", 1, "packets per hop (1-3)")
		fs.Parse(args)
		if fs.NArg() != 1 {
			usage()
		}
		fam := 0
		if *v4 {
			fam = 4
		}
		if *v6 {
			fam = 6
		}
		enc := json.NewEncoder(os.Stdout)
		Trace(ctx, TraceRequest{Job: "cli", Target: fs.Arg(0), Family: fam, Count: *count}, func(e Event) { enc.Encode(e) })
	default:
		usage()
	}
}
