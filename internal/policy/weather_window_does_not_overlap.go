package policy

import (
	"time"
	"windops/internal/fault"
)

func EvaluateWeatherWindowDoesNotOverlap(ctx Context) (Result, error) {
	if err := requireTenant(ctx, "policy.window_overlap"); err != nil {
		return Result{}, err
	}
	if len(ctx.ExistingStarts) != len(ctx.ExistingEnds) || len(ctx.ExistingStarts) != len(ctx.ExistingIDs) {
		return Result{}, fault.New(fault.CodeInvalid, "policy.window_overlap", "existing window vectors must align")
	}
	if !ctx.StartsAt.Before(ctx.EndsAt) {
		return Result{}, fault.New(fault.CodeInvalid, "policy.window_overlap", "candidate window must be increasing")
	}
	conflicts := make([]string, 0)
	for i := range ctx.ExistingStarts {
		existingStart, existingEnd := ctx.ExistingStarts[i], ctx.ExistingEnds[i]
		if !existingStart.Before(existingEnd) {
			continue
		}
		overlapStart, overlapEnd := ctx.StartsAt, ctx.EndsAt
		if existingStart.After(overlapStart) {
			overlapStart = existingStart
		}
		if existingEnd.Before(overlapEnd) {
			overlapEnd = existingEnd
		}
		if overlapStart.Before(overlapEnd) {
			conflicts = append(conflicts, ctx.ExistingIDs[i])
		}
	}
	if len(conflicts) > 0 {
		result := deny("window_conflict", "confirmed weather windows overlap")
		result.IDs = cloneStrings(conflicts)
		return result, nil
	}
	return allow("weather window does not overlap another confirmed window"), nil
}

var _ = time.Second
var _ = fault.CodeInvalid
