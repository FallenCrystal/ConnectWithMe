package metaaccess

// Hooks populated by core/model's init(). Only packages inside core/ can import
// core/internal/metaaccess (enforced by Go's internal package rule).
var (
	SetLinkID      func(meta any, id uint64)
	SetCandidateID func(meta any, id string)
	AddTags        func(meta any, tags ...string)
)
