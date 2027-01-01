# Publishing the AMEP packages

| Package | Registry | Install | Source |
|---|---|---|---|
| `amep-protocol` | PyPI | `pip install amep-protocol` | `packages/python` |
| `@stafordtituss/amep` | npm | `npm install @stafordtituss/amep` | `packages/js` |

npm refused the unscoped name `amep` as too similar to existing packages, so the npm package is scoped under the author's npm account.

Both ship the `amep-protocol` command-line tool, and both carry `LICENSE` and `NOTICE`. CI checks that those copies match the repository root.

Publish only after the repository is public and the name search is done. Once a version is on PyPI or npm it cannot be replaced, only superseded.

## One-time setup

**PyPI (no token needed: trusted publishing)**

1. Create an account at pypi.org and turn on two-factor authentication.
2. Go to *Your account → Publishing → Add a new pending publisher*, and enter: PyPI project name `amep-protocol`, owner `stafordtituss`, repository `amep`, workflow `release.yml`, environment `pypi`.
3. In the GitHub repository, create an environment named `pypi` (*Settings → Environments*). Optionally require your approval for each deployment.

**npm**

1. Create an account at npmjs.com and turn on two-factor authentication.
2. Create a *granular access token* with read and write access to packages, with **"Bypass two-factor authentication"** enabled. Without that, npm refuses automated publishes from accounts with 2FA on.
3. Store it in the GitHub repository as the secret `NPM_TOKEN` (*Settings → Secrets and variables → Actions*).
4. npm provenance (`--provenance`) needs the repository to be public.

## Releasing

Between releases, `main` carries a development version after the last release (`0.3.11.dev0` on PyPI's spelling, `0.3.11-dev.0` on npm's), and `LAST_RELEASE` in both packages names the release it follows. So a build from `main` says it's unreleased: `amep-protocol version` prints `amep-protocol 0.3.11.dev0 (unreleased build after 0.3.10; AMEP 0.3.0-draft.1)` (with the commit when it runs from a git checkout), the verdict statements it signs carry `0.3.11.dev0`, and the default SVR `verifier.id` is the repository URL with the version, not a PyPI or npm page that doesn't hold its code. Only the released commit carries the release's version.

1. Set the release version in `packages/python/pyproject.toml`, `packages/python/src/amep_protocol/__init__.py` (`__version__` and `LAST_RELEASE`), `packages/js/package.json` and `packages/js/src/index.mjs` (`VERSION` and `LAST_RELEASE`). Python uses PEP 440 (`0.2.0a5`), npm uses SemVer (`0.2.0-alpha.5`).
2. Make sure CI is green on `main`.
3. Tag and push: `git tag v0.2.0a5 && git push --tags`. Then `python3 -I tools/version_check.py` passes on the tagged commit.
4. The `release` workflow builds both packages, publishes to PyPI by trusted publishing, and to npm with provenance.
5. **Right after the release, bump `main` to the next development version:** `__version__ = "0.2.0a6.dev0"` / `"version": "0.2.0-alpha.6.dev.0"` (or `0.3.12.dev0` / `0.3.12-dev.0` after `0.3.11`), keeping `LAST_RELEASE` at the release just made. Without this, every build from `main` calls itself the release and signs statements in its name.

`tools/version_check.py` checks all of this: the four version strings agree (in each registry's spelling), both packages name the same `LAST_RELEASE`, and the version is either a development version after `LAST_RELEASE` (whose `v` tag exists, when the clone has tags) or a release equal to `LAST_RELEASE` with its tag at `HEAD`. It checks `amep-mcp`'s three version strings the same way, against `mcp-v*` tags.

To rehearse the Python release without publishing for real, point a copy of the workflow at TestPyPI (`repository-url: https://test.pypi.org/legacy/`) and add a matching trusted publisher on test.pypi.org.

## The MCP server (`amep-mcp`)

`packages/mcp` is released separately, with tags `mcp-v*`, because it changes on its own schedule. It is listed in the official MCP Registry as `io.github.stafordtituss/amep-verifier`; the registry stores only metadata and points to the PyPI package.

**Before each release**

1. Rebuild the bundled suites if the vectors changed: `python3 -I packages/mcp/build_suite.py` (`--check` verifies the bundle is current).
2. Set the release version in `packages/mcp/pyproject.toml`, `packages/mcp/src/amep_mcp/__init__.py`, and both `version` fields in `packages/mcp/server.json`.
3. Run the tests: `PYTHONPATH=packages/python/src:packages/mcp/src python -m unittest discover -s packages/mcp/tests`.

**After each release**, bump those three files on `main` to the next development version (`0.1.1` → `0.1.2.dev0`), as for the main packages, so a server built from `main` doesn't report the release's version with a different bundled suite.

**One-time setup: PyPI trusted publisher.** Add a pending publisher for project `amep-mcp`: owner `stafordtituss`, repository `amep`, workflow `release-mcp.yml`, environment `pypi`. Then add `.github/workflows/release-mcp.yml`:

```yaml
name: release-mcp
on:
  push:
    tags: ["mcp-v*"]
permissions:
  contents: read
jobs:
  pypi:
    runs-on: ubuntu-latest
    environment: pypi
    permissions:
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: |
          python -m pip install --quiet build
          python -I packages/mcp/build_suite.py --check
          python -m build packages/mcp --outdir dist
      - uses: pypa/gh-action-pypi-publish@release/v1
```

**Release:** `git tag mcp-v0.1.0a1 && git push --tags`, then wait for the package to appear on PyPI.

**Then list it in the MCP Registry** (the PyPI README carries the `mcp-name: io.github.stafordtituss/amep-verifier` marker the registry checks for ownership):

```
brew install mcp-publisher
cd packages/mcp
mcp-publisher login github
mcp-publisher publish
```

Check it with `curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.stafordtituss/amep-verifier"`.
