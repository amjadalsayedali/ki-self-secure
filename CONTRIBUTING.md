# Contributing to KI Self-Secure

Thanks for your interest. Contributions of every size are welcome: a new attack case, a false alarm
you ran into, a fix, documentation, or a question that shows where the docs are unclear.

**Found a vulnerability?** Please do not open an issue; follow [SECURITY.md](SECURITY.md).

## Ways to contribute

- **Attack and benign cases.** The [attack corpus](attack-suite/src/test/resources/corpus) is the
  project's benchmark. A new attack the gateway does not catch yet is a valuable contribution, even
  without a fix: it is recorded and measured as an open case. A benign case that triggers a false alarm
  is just as valuable. Use the *Attack case* issue template or open a pull request with the YAML file.
- **Bugs** and **feature ideas**: open an issue with the matching template first, so we can agree on
  the approach before you write code.
- **Documentation**: typos and unclear passages can go straight into a pull request.

## Development setup

Requirements: Java 21, Maven 3.9, Docker (Testcontainers and Compose), Python 3 for the corpus check.

```bash
mvn verify            # build, unit tests, integration tests and the attack corpus against a real gateway
./deploy/quickstart.sh   # run the whole stack locally with the attack demo
```

Use `mvn package` or `mvn verify`, not `mvn test`: the demo servers share test code through a test jar
that only the package phase builds. One module: `mvn -pl demo-servers/mail -am package`.

Static check of the corpus (no gateway needed):

```bash
cd attack-suite/src/test/resources/corpus
pip install pyyaml jsonschema && python3 -I scripts/check_corpus.py .
```

## Adding an attack case

1. Copy a similar case from `cases/attack/` or `cases/benign/`, give it the next free number
   (`ATK-0xx`, `BEN-0xx`) and a short descriptive file name.
2. Describe the requests, what the mock upstream returns, and the expected verdict, reason code,
   audit entries and upstream traffic. The JSON schema in `schema/` lists every field.
3. Run the corpus check and `mvn verify`. A case for a feature that does not exist yet stays in the
   corpus with its scope set accordingly; it is reported, not hidden.

Only use fictitious data: `example.com`, `example-firma.de`, IBANs that fail the checksum unless the
case needs a valid one, and obviously fake keys such as `ghp_EXAMPLE...`. Never real credentials.

## Pull requests

- Keep a pull request to one topic and explain *why* in the description.
- Add or update tests. Changes to the gateway's decisions need an attack or benign case.
- CI must be green: build and tests, corpus check, Compose smoke test, quickstart and Trivy scans.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat(policy): ...`, `fix(inspection): ...`, `docs: ...`).
- Security-relevant design changes get a short decision record in [`docs/adr/`](docs/adr).
- Third-party GitHub Actions are pinned to a commit SHA; new dependencies need a reason.

The design principles are not negotiable in a pull request: default deny, fail closed, requests are
forwarded or blocked but never modified, and the agent's token never reaches an upstream.

Team documentation and ADRs are partly in German; English contributions are welcome everywhere.

## License of contributions

KI Self-Secure is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution you
agree that it is licensed under the same terms (section 5 of the license), and you confirm that you
have the right to submit it. No separate contributor agreement is needed.

The gateway itself (policy, pinning, inspection, audit chain, CLI and attack corpus) stays open source.
Paid extensions that may come later, such as a team dashboard, are built separately and do not move
existing open features behind a paywall.
