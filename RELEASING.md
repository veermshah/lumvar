# Releasing Lumvar

Push a version tag; the release workflow builds macOS (arm64, x64), Windows (x64, MSI), and Linux (x64, arm64) binaries and publishes them, with shell and PowerShell installers, to [GitHub Releases](https://github.com/veermshah/lumvar/releases):

```sh
# bump `version` in Cargo.toml, server.json, and plugin manifests, then
git tag v0.4.1 && git push origin v0.4.1
```

Releases use the built-in `GITHUB_TOKEN`. Or run the *Scheduled release* workflow by hand with a `bump` of patch, minor or major: it bumps versions, tags and pushes for you (needs `GH_RELEASES_TOKEN` so the tag push triggers `release.yml`).

## Publishing to npm and PyPI

When a release succeeds, `.github/workflows/publish.yml` downloads its archives, repackages them with `scripts/package.py` (an npm package `lumvar` with one optional dependency per platform, `lumvar-darwin-arm64` and friends, and one PyPI wheel per platform), smoke-tests them, and publishes. It needs credentials once:

- **npm:** a repository secret `NPM_TOKEN` (an npm granular access token with read and write access to packages). After the first publish you can switch to npm trusted publishing for each package (repository `veermshah/lumvar`, workflow `publish.yml`, environment `npm`) and delete the token.
- **PyPI:** add a pending trusted publisher at pypi.org for project `lumvar` (owner `veermshah`, repository `veermshah/lumvar`, workflow `publish.yml`, environment `pypi`). No token needed. A `PYPI_API_TOKEN` secret works too.

To publish an existing release again, run *Publish packages* by hand with its version.
