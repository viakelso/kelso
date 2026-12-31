package files

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/policy"
)

// RuntimePolicy is the files section as the op runtime's file step applies it (opruntime.FilePolicy): files.max_bytes
// as the transfer's cap, and the allowlist after the sniff on an inline delivery. A rules load that fails refuses the
// step: content is never delivered under defaults because the policy failed to load.
type RuntimePolicy struct {
	Rules FileRulesSource
	// Issuer is the gateway's own (DelivererConfig.Issuer).
	Issuer string
}

var _ opruntime.FilePolicy = RuntimePolicy{}

// MaxBytes implements opruntime.FilePolicy.
func (p RuntimePolicy) MaxBytes(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (int64, error) {
	if p.Rules == nil {
		return 0, kelso.New(problem.Internal, "files: no rules")
	}
	r, err := p.Rules.FileRules(ctx, wsp, con)
	if err != nil {
		return 0, err
	}
	return r.MaxBytes, nil
}

// CheckInline implements opruntime.FilePolicy: Sniff, then CheckSniffed under the connection's rules.
func (p RuntimePolicy) CheckInline(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, declared string,
	head []byte) error {
	if p.Rules == nil {
		return kelso.New(problem.Internal, "files: no rules")
	}
	r, err := p.Rules.FileRules(ctx, wsp, con)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "files policy")
	}
	return CheckSniffed(r, Sniff(declared, head))
}

// CheckBinary implements opruntime.FilePolicy.
func (p RuntimePolicy) CheckBinary(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, declared string,
	body []byte) (string, bool, error) {
	s := Sniff(declared, body)
	if s.Encoding != "" {
		// Text-like (25 Text-like files): screened as text, as a downloaded file with these bytes would be.
		return screenText(body), true, nil
	}
	if p.Rules == nil {
		return "", false, kelso.New(problem.Internal, "files: no rules")
	}
	r, err := p.Rules.FileRules(ctx, wsp, con)
	if err != nil {
		return "", false, kelso.Wrap(problem.Internal, err, "files policy")
	}
	if err := CheckSniffed(r, s); err != nil {
		return "", false, err
	}
	if r.MaxBytes > 0 && int64(len(body)) > r.MaxBytes {
		return "", false, kelso.New(problem.FileTooLarge, "files.max_bytes")
	}
	if r.Binary != policy.BinaryAllow {
		return "", false, kelso.New(problem.FileTypeRefused, "files.binary")
	}
	// 25 Binary files: up to FileScreenMax the printable runs are scanned, and a hit withholds the whole body, unless
	// the connection lets sensitive text through: the answer then lists it as unscreened, as any binary.
	if int64(len(body)) <= core.FileScreenMax && residueOf(ctx, body, p.Issuer).withholds(r.LetsSensitiveThrough) {
		return "", false, kelso.New(problem.WithheldByFilter, "printable runs")
	}
	return "", false, nil
}
