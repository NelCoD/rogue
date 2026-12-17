module rogue.local/sshtransport

go 1.27.4

require (
	golang.org/x/crypto v0.62.0
	gvisor.dev/gvisor v0.0.0-20261206181830-9612017e38f7
	rogue.local/core v0.0.0
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	rogue.local/journal v0.0.0 // indirect
)

replace rogue.local/core => ../core

replace rogue.local/journal => ../../journal
