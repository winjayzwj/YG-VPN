package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: yg-tunnel <relay-bridge|helper-daemon>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "relay-bridge":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "relay-bridge accepts configuration on stdin")
			os.Exit(1)
		}
		if err := runRelayBridge(ctx, os.Stdin, os.Stdout); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"type": "error", "error": err.Error()})
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "helper-daemon":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "helper-daemon takes no additional arguments")
			os.Exit(1)
		}
		if err := runHelperDaemon(ctx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
