module rogue.local/control

go 1.27.4

require (
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
	golang.org/x/time v0.15.0
	rogue.local/core v0.0.0
	rogue.local/gateway v0.0.0
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/sys v0.50.0 // indirect
	gvisor.dev/gvisor v0.0.0-20261206181830-9612017e38f7 // indirect
	rogue.local/journal v0.0.0 // indirect
)

replace rogue.local/core => ../../client/core

replace rogue.local/gateway => ../go

replace rogue.local/journal => ../../journal
