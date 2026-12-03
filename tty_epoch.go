package main

import "fmt"

// resetEpoch: DTR low then high (each is a synchronous SET_CONTROL_LINE_STATE;
// a DTR change starts a new CDC generation on the device), then retire any
// stale host input at that boundary. No settle delay.
func resetEpoch(fd uintptr) error {
	if err := setDTR(fd, false); err != nil {
		return fmt.Errorf("DTR low: %w", err)
	}
	if err := setDTR(fd, true); err != nil {
		return fmt.Errorf("DTR high: %w", err)
	}
	return clearInput(fd)
}

// abortEpoch leaves a body window: drop unsent host output first, so no
// stale body byte follows the reset.
func abortEpoch(fd uintptr) error {
	discardOutput(fd)
	return resetEpoch(fd)
}
