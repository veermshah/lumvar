# Releasing Lumvar

Push a version tag; the release workflow builds macOS (arm64, x64), Windows (x64, MSI), and Linux (x64, arm64) binaries and publishes them, with shell and PowerShell installers, to the public [veer-site releases](https://github.com/veermshah/veer-site/releases):

```sh
# bump `version` in Cargo.toml, then
git tag v0.3.2 && git push origin v0.3.2
```

Requires the `GH_RELEASES_TOKEN` repository secret (a token with `repo` access to `veermshah/veer-site`). Or run the *Scheduled release* workflow by hand with a `bump` of patch, minor or major: it bumps `Cargo.toml`, tags and pushes for you.

## Publishing to npm and PyPI

When a release succeeds, `.github/workflows/publish.yml` downloads its archives, repackages them with `scripts/package.py` (an npm package `lumvar` with one optional dependency per platform, `lumvar-darwin-arm64` and friends, and one PyPI wheel per platform), smoke-tests them, and publishes. It needs credentials once:

- **npm:** a repository secret `NPM_TOKEN` (an npm granular access token with read and write access to packages). After the first publish you can switch to npm trusted publishing for each package (repository `veermshah/lumvar`, workflow `publish.yml`, environment `npm`) and delete the token.
- **PyPI:** add a pending trusted publisher at pypi.org for project `lumvar` (owner `veermshah`, repository `veermshah/lumvar`, workflow `publish.yml`, environment `pypi`). No token needed. A `PYPI_API_TOKEN` secret works too.

To publish an existing release again, run *Publish packages* by hand with its version.
