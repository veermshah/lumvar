# Contributing to Lumvar

Thanks for helping. Bug reports, examples, docs fixes and code are all welcome.

## Before you start

- Open an issue first for anything larger than a small fix, so we can agree on the approach.
- Run `cargo test --workspace` before opening a pull request. New diagnostics need an entry in the code registry (`crates/lumvar-syntax/src/codes.rs`) and a UI test in `tests/ui/`.
- Keep `docs/agent-guide.md` accurate: every program in it is compiled by the test suite.

## Contributor license agreement

Lumvar is licensed under the GNU Affero General Public License v3 or later, with the Lumvar Program and Output Exception (see LICENSE and LICENSE-EXCEPTION.md). The copyright holder also offers commercial licenses. To keep that possible, every contribution is accepted under the following terms. By opening a pull request or otherwise submitting a contribution, you agree to them.

1. **Your rights.** You confirm that you wrote the contribution, or otherwise have the right to submit it under these terms, and that it does not knowingly infringe anyone else's rights. If your employer has rights in your work, you confirm that they allow you to contribute it.
2. **License to Lumvar's copyright holder.** You grant Veer Shah (the "Maintainer"), and anyone who later holds the copyright in Lumvar, a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, copy, modify, distribute, sublicense and relicense your contribution, under the AGPLv3 and under any other license, including proprietary and commercial licenses.
3. **Patent license.** You grant the Maintainer and every recipient of Lumvar a perpetual, worldwide, royalty-free, irrevocable patent license for any patent claims you can license that your contribution, alone or combined with Lumvar, would infringe.
4. **You keep your copyright.** This is a license, not an assignment. You can still use your contribution in any way you like.
5. **Open availability.** The Maintainer will keep making Lumvar, including your contribution, available under the AGPLv3 or a later version of the GNU Affero General Public License, with the Program and Output Exception.
6. **No warranty.** Your contribution is provided as is.

Add this line to the description of your first pull request:

> I have read CONTRIBUTING.md and agree to the contributor license agreement for this and my future contributions to Lumvar.
