# Pull Request

## Summary

Describe what changed and why.

## Checklist

- [ ] Strictly authorized, defensive, and non-destructive (keeps `ScopeGuard`, `task_roe`, `intercept`, redaction, and prompt-injection guards intact)
- [ ] No secrets, `.env`, `keys/`, `data/`, `backups/`, or real target artifacts included
- [ ] `bash ./scripts/validate.sh` passes
- [ ] Relevant Go (`go test -race ...`) and/or frontend (`npx tsc --noEmit`) checks pass
- [ ] Commit email matches a verified email on your GitHub account
