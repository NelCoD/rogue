module rogue.local/gateway

go 1.27.4

require (
	golang.org/x/sys v0.50.0
	rogue.local/journal v0.0.0
)

replace rogue.local/journal => ../../journal
