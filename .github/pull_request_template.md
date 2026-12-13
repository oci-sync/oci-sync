<!-- What does this change, and why? Link the issue or user story. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`), as CONTRIBUTING.md explains.
- [ ] Tests cover the change, and `make test` passes.
- [ ] **Documentation**: if this changes anything users can see (behaviour, the interface,
      the API, a setting, an error, a default, a deployment file), the documentation in
      `docs/content` is updated in this pull request; a new or changed variable in
      `internal/config/vars.go` is followed by `make docs-config`. Otherwise, say here why
      none is needed.
