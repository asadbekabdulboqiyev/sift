package dashboard

import "context"

func auditActor(ctx context.Context) string {
	subject, ok := PrincipalFromContext(ctx)
	if !ok {
		return ""
	}
	return subject
}
