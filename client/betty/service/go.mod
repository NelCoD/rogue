module rogue.local/betty/service

go 1.27.4

require (
	github.com/Microsoft/go-winio v0.6.2
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	golang.zx2c4.com/wireguard/windows v1.1.1
	gvisor.dev/gvisor v0.0.0-20261206181830-9612017e38f7
	rogue.local/core v0.0.0
	rogue.local/journal v0.0.0
	rogue.local/sshtransport v0.0.0
)

replace rogue.local/core => ../../core

replace rogue.local/sshtransport => ../../sshtransport

replace rogue.local/journal => ../../../journal

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/time v0.15.0 // indirect
)
