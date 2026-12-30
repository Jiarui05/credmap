package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/Jiarui05/credmap/internal/cli"
	"github.com/Jiarui05/credmap/internal/ui"
)

func main() {
	root := cli.NewRootCmd()
	if err := root.Execute(); err != nil {
		var exitErr *cli.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.Err != nil {
				fmt.Fprintln(os.Stderr, ui.ErrorStyle.Render("✗ "+exitErr.Err.Error()))
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, ui.ErrorStyle.Render("✗ "+err.Error()))
		os.Exit(1)
	}
}
