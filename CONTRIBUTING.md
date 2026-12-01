# Contributing to tenantdiff

Thank you for contributing to `tenantdiff`!

## Licensing and Developer Certificate of Origin (DCO 1.1)

All contributions to `tenantdiff` are licensed under the **Apache License 2.0 (`Apache-2.0`)**, following an `inbound=outbound` model. We do **not** require a Contributor License Agreement (CLA).

Every commit MUST include a `Signed-off-by` trailer certifying that you have the right to submit the contribution under the [Developer Certificate of Origin (DCO) 1.1](https://developercertificate.org/):

```text
Signed-off-by: Your Name <your.email@example.com>
```

You can add this line automatically with `git commit -s`. By signing off a commit, you certify that:

1. The contribution was created in whole or in part by you and you have the right to submit it under the `Apache-2.0` license; or
2. The contribution is based upon previous work covered under an appropriate open-source license and you have the right under that license to submit the modified work; or
3. The contribution was provided directly to you by someone who certified (1), (2), or (3); and
4. You understand and agree that this project and the contribution are public and that a record of the contribution (including all personal information you submit with it) is maintained indefinitely and may be redistributed consistent with this project or the `Apache-2.0` license.

## Mandatory Source File Header

Every `.go` file in this repository MUST start with the standard SPDX header:

```go
// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0
```

## Dependency & Scope Policy (v0.1)

- Allowed direct/transitive dependency licenses: `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC` only.
- Builds must pass with `CGO_ENABLED=0`, `go test -race ./...`, `go vet ./...`, `go-licenses check`, and `govulncheck ./...`.
- Architectural changes beyond the frozen v0.1 scope (`docs/design/05-mvp-v01-readiness.md`) require an ADR update first.
