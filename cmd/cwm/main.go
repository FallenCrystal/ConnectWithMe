package main

import (
	"os"

	"ConnectWithMe/cmd/cwm/commands"
)

func main() {
	os.Exit(commands.Execute())
}
