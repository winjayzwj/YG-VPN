package engine

// Closing the job also ends descendants a helper may have launched.
type child struct {
	pid  uint32
	done <-chan struct{}
	stop func()
}
