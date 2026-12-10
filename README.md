# Protect Me

**Keep AI agents, merges, and attackers inside the lines you set.**

Protect Me is a three-part kit for founders and small teams who run several repos and let AI agents (Claude, ChatGPT, Codex, Copilot) write code in them:

| Module | What it does | Runs on |
|---|---|---|
| **Gate** (`gate/`) | Reads one `worlds.json` map of your repos and tells you, per repo and per patch: HEALTHY / AT_RISK / UNVERIFIED / BLOCKED / FROZEN, why, what it breaks downstream, and the single next step. Anything you didn't declare is reported as UNKNOWN, never guessed. | Python 3.9+, stdlib only, no network |
| **Shield** (`shield/`) | Drop-in edge defense for a Cloudflare Worker: per-IP rate limit on your dynamic routes (fail-closed), scanner probes answered by an inert decoy, unverified "I'm Googlebot" claims flagged, tamper-evident HMAC receipts, no raw IPs logged. | Cloudflare Workers (Node adapter included) |
| **Contract** (`contract/`) | An operating contract your AI agents load before touching code: who has authority, evidence labels, gates (commit → PR → CI → merge → deploy → runtime), rollback-first changes, receipts, and one report format. | Any agent that reads skills / instructions |

Extracted from the tooling Juss & Co built to run its own multi-repo, multi-agent portfolio.

---

## Customer installation

Customer installation materials and software distribution are intended for authenticated accounts with a verified product entitlement. JussPay is the designated billing authority. Customer download availability has not yet been verified. This public overview is not an installation or access grant. Existing security policies and evidence requirements remain in force.

## Plans

| Plan | For | Includes | Price |
|---|---|---|---|
| Solo | one founder, unlimited own repos | Gate + Shield + Contract, updates for 12 months | [PRICE] |
| Team | up to [N] seats | Solo + onboarding call to map your `worlds.json` | [PRICE] |
| Done-for-you | portfolio setup | we map your repos, install Shield, wire CI | [PRICE] |

Buy / contact: [CONTACT EMAIL OR CHECKOUT LINK]

---

License: commercial. See [LICENSE](LICENSE). © [YEAR] [SELLER LEGAL NAME].
