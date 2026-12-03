# Personal GitHub repo and personal Azure subscription

The project is a personal, open-source project using public and synthetic data only, so the repo stays under the personal GitHub account and deploys to a personal Azure subscription rather than ABCorp's org and tenant. GitHub Actions runs tests on every PR and, on merge to `main`, builds the image and deploys to Container Apps (ADR-0004), signing in to Azure with OIDC federated credentials so no Azure secret is stored in GitHub.

## Consequences

- Corporate-account tooling rules (e.g. hooks requiring the ABCorp `gh` account) don't fit this repo and need an exception for it.
- Moving it under ABCorp later means moving the repo, the subscription and the OIDC trust together.
