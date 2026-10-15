package identityquery

import "context"

// Borrow pins a runtime generation through the complete callback. The supplied
// context is cancelled when that generation retires. Neither the service nor
// its borrowed backend may escape the callback.
type Borrow func(context.Context, func(context.Context, *Service) error) error
