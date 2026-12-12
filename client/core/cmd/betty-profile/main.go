package main

import (
	"fmt"
	"os"
	"rogue.local/core"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: betty-profile profile.json")
		os.Exit(2)
	}
	id, err := core.LoadImport(os.Args[1])
	if err == nil {
		var text string
		text, err = core.EncodeProfile(id)
		clear(id.PrivateKey)
		if err == nil {
			_, err = fmt.Println(text)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
