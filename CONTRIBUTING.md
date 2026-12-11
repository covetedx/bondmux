# Contributing

- Keep `go.mod` free of external Go dependencies (standard library only).
- Include tests for bug fixes and new behavior.
- Verify changes before opening a pull request:

```bash
go vet ./...
go test -race -v ./...
```
