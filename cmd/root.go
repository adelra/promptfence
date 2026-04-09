package cmd

import (
	"fmt"
	"os"
)

func Execute() error {
	if len(os.Args) < 2 {
		printUsage()
		return nil
	}

	switch os.Args[1] {
	case "serve":
		return runServe()
	case "version":
		fmt.Println("promptfence v0.1.0")
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown command: %s", os.Args[1])
	}
}

func printUsage() {
	fmt.Println(`PromptFence - PII & sensitivity detection proxy for LLMs

Usage:
  promptfence <command> [flags]

Commands:
  serve     Start the proxy server
  version   Print version information

Flags:
  -h, --help   Show help

Use "promptfence serve --help" for more information about the serve command.`)
}
