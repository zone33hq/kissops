# Licensing

KissOPS is **AGPL-3.0-only**. The full text is in [`LICENSE`](./LICENSE).
Copyright 2026 Zone33 Technologies SASU, which runs the hosted service and
sells what is listed below.

One licence, one repository, one binary, everything in it. There is no
open-core split and no paid edition holding features back. The self-hosted
build and the hosted service run the same code.

## What that means for you

Run it, read it, modify it, self-host it — for anything, including
commercially, at no cost. If you modify KissOPS **and let other people use it
over a network**, the AGPL asks you to publish your changes under the same
licence. Running an unmodified copy for your own organisation triggers nothing.

Every feature is here. Errors, logs, uptime and cron monitoring, host vitals,
backup monitoring, alert routing, on-call rotations, status pages, the warroom.
Nothing is held back for a paid tier. The binary carries no licence key and
makes no licence check.

## How this is paid for

Nothing for sale is a feature. Four things are, all of them around the same
build:

- **Hosting.** The hosted service runs the code in this repository. You pay
  for someone else to run it, keep it upgraded and pick up the phone.
- **Support.** A person and a deadline: a response-time SLA, a named contact,
  help with upgrades and with security questionnaires.
- **Assurance.** Long-term-support releases with backported security fixes,
  signed images, an SBOM, a hardening guide, a penetration-test summary — the
  evidence a regulated buyer's auditor asks for.
- **A commercial licence.** The same code under non-AGPL terms, for
  organisations whose policy forbids the AGPL. It is sold only as part of a
  support contract, never on its own, and it unlocks nothing: the AGPL build
  is the only build.

If you would rather run it yourself, run it — that path is not a trial.

### What `internal/plan` is

The code contains plan checks, and you should know what they do. The package
`internal/plan` holds the limits of the **hosted service's** plans: on the
cheaper hosted tiers, some collaboration features (alert comments, bulk
actions, the full alert timeline, list history beyond 7 days), the log
archive, archiving to your own bucket, and SMS and voice sent through
Zone33's own provider accounts are reserved for higher tiers. A self-hosted
install (the default, `DEPLOY_MODE=self_hosted`) runs its organisation on
the `self_hosted` plan, and every check in that package
grants it the maximum: no limit, no gate, no upgrade prompt. A test
(`TestSelfHostedGetsEverything`) fails if a new check forgets that rule.

## What the AGPL does and does not do

It is worth being straight about this, because the licence is often chosen for
a reason it does not deliver.

The AGPL **does not** stop someone from hosting KissOPS and competing with us.
It requires them to publish their modifications. A competitor who complies is
entitled to compete. Licences that actually forbid that — SSPL, BSL — are not
open source, and calling something open source that is not is worse than
charging for it honestly.

What it does do is keep the improvements circulating: nobody builds a closed
derivative of this and keeps the work.

The name is a separate matter from the code: see [`TRADEMARK.md`](./TRADEMARK.md).

## Contributing

Contributions are certified with the
[Developer Certificate of Origin](https://developercertificate.org/) — one
`-s` on your commit — and are accepted **inbound under the Apache License 2.0**,
then distributed **outbound under the AGPL-3.0**. In plain words:

- You keep your copyright.
- You grant the project the right to use your contribution under Apache-2.0,
  patent grant included.
- The project ships it to everyone under the AGPL, and may also ship it under
  the commercial licence above.

Why this and not a signed agreement: the sign-off you already make certifies
that you have the right to submit under the licence named in
[`CONTRIBUTING.md`](./CONTRIBUTING.md), so there is no form, no bot and no
separate contract.

Why not the DCO alone: a commercial licence needs the right to ship every line
under other terms, and a DCO grants no such right. Setting the rule before the
first outside pull request is what keeps it honest. Adding it later, after
people have contributed under different terms, is the rug pull everyone has
seen and nobody forgives.

The AGPL edition is complete and stays complete. If the licence ever changes,
the new one is approved by the
[Open Source Initiative](https://opensource.org/licenses), and what was
released under the AGPL stays under the AGPL. That promise is the whole deal,
and this page is where it is written down.
