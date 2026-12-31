package state

// SetWithdrawn sets what runs after WithdrawConsent stored the withdrawal and before it reads the credential (nil: nothing).
func (s *State) SetWithdrawn(f func()) { s.withdrawn = f }

// SetNumbersInAll sets how many numbers are kept in all.
func (s *State) SetNumbersInAll(n int) { s.numbersMax = n }
