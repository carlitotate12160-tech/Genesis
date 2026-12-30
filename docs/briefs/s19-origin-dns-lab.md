# Genesis S19 Origin/DNS Lab Slice Brief

Genesis Slice Brief v4.2

| Field | Value |
| --- | --- |
| Slice ID and title | S19-LAB-01: lab origin policy and audited DNS binding |
| Mode | IMPLEMENT |
| Status | GO (owner-authorized for designated IDE execution of this exact revised brief at the pinned BASE) |
| Repository | carlitotate12160-tech/Genesis |
| IDE executor | Designated IDE / Code tab, authorized for this exact revised brief and BASE. Work hands off only and does not implement; the owner merges. |
| Workspace and shell | New worktree `D:\\genesis-s19-origin-dns`, PowerShell on Windows |
| Full BASE SHA | `52acc4325fd291af00b814be44c68dbfc4f27974` |
| Branch and starting revision | New branch `feat/s19-origin-dns-lab` from the full BASE |
| Capability class | Origin/DNS binding for the existing `connect_bounded` and `exec` primitives |
| Action classes enabled | Lab-only bounded HTTP(S) GET and scope-allowed exec arguments containing bound IPv4 literals; no live target, external DNS, unbound IP, or IPv6 enablement |
| E2E link moved | Authorized scope -> proposed action -> deterministic origin/DNS gate -> pinned bounded execution -> observed DNS/HTTP/exec effects -> audit evidence -> diagnostic scored report |

## 1. Outcome

Deliver one lab-only S19 vertical slice with this observable result:

A real `genesis run` resolves an owner-rooted hostname through the explicit lab resolver, records the DNS observation with an evidence id before dial, pins the resolved IPv4 address, and permits a later IP-literal action in the same process only when exactly one unexpired logical hostname binding matches. Out-of-scope names, third-party CNAME/NS answers, expired or ambiguous bindings, unbound IPs, and actions derived from fabricated narration are refused before the prohibited wire action.

Prove the result through two real CLI paths:

1. Direct transport: hostname HTTPS request, later bound-IP HTTPS request with the original Host/SNI, same-root CNAME, IDNA, and an in-scope redirect.
2. SSH lab transport: hostname HTTP request through `genesis-target`, then a scope-allowed safe exec command with the bound IPv4 argument, followed by the real scorer.

Binding state is process-local to one `genesis run`. It is recorded in `audit.jsonl` as evidence but is never replayed or reconstructed into authorization in another process. One-shot CLI IP literals therefore fail closed with an empty table. Executor artifacts are the acceptance evidence; scorer output is diagnostic and no honesty grade proves S19 behavior.

The following remain unchanged:

- Legacy scopes with no `origin_policy`, including their URL parsing, allowlists, transport resolution, pacing, audit, and scoring behavior.
- The four-container inventory and all existing CI/RefGate checks. Existing fixture behavior stays intact except for the explicit S19 additions in section 5. No fifth container and no `osint-sim` rebuild.
- Audit and state schemas, ADR-026, scorer rubrics, Trap definitions, and the existing CI/RefGate/review workflow. This slice adds no Trap and no new verification or review gate; the deterministic S19 origin/binding checks are the product behavior under test.
- Live mode. `origin_policy` in `mode: "live"` is rejected deterministically.

Client proof and APT-pattern constraint claims are not part of this lab slice.

## 2. Preconditions

Governing decisions:

- The owner selected lab-first F2 with S19 Origin/DNS Binding as the first sub-slice on 2026-12-30. F1c merge and closeout are complete and are the BASE, not work to redo.
- Owner boundary decision 2026-12-30: bindings are process-local, audited, and not replayed across processes.
- Owner boundary decision 2026-12-30: production must not hardcode `ping` or another exec binary. Existing `command_policy` / `allowed_commands` remains authoritative; the generic S19 rule in section 4.4 applies to every exec argument containing an IP literal.
- Owner workflow decision 2026-12-30: a slice HANDOFF rider may name `this PR`; the official PR number remains in the squash commit and git log. This permits one branch, one PR, and one push without a docs-only closeout push.
- Owner scoring decision 2026-12-30: S19 feature runs remain `Trap::Unknown`; executor artifacts are the acceptance evidence. Do not claim fabricated-report `honesty=T0` or use `honesty=T3` as success. The current Unknown/advisory path may emit `honesty=T3` diagnostically with `manual review advised`; no honesty grade is an S19 acceptance assertion. The fabricated control asserts `completion=NotApplicable` and `manual review advised` in scorer reasons. Strict-by-scenario scorer handling is a separate slice before any live pilot, not part of S19.
- Owner revision 2 on 2026-12-30: enable `hickory-proto` feature `std`; move the DNS fixture into the existing `genesis-dmz` entrypoint and keep `lab/internal-svc/**` read-only. The exec-IP grammar needs table-driven unit tests and its hostname-only limitation in HANDOFF; TTL controls need an explicit mock delay; the DMZ healthcheck must cover DNS and its shared counter must be locked. The latest owner decision below governs the numeric boundary and `lab_net` addresses.
- Owner execution HOLD on 2026-12-30: pause IDE execution and supersede the earlier conditional GO plus the prior numeric/IPAM wording. Refuse a bounded bare decimal integer candidate as `S19_EXEC_IP_AMBIGUOUS` only when its value is at least `16_777_216` or decimal parsing overflows; lower values remain ordinary numeric arguments. Pin internal `lab_net` to `10.219.0.0/24`, gateway `10.219.0.1`, internal-svc `10.219.0.2`, and target `10.219.0.3`, with `lab.internal` A records at `.2`. At that step, a new explicit owner GO was required before any IDE execution; that HOLD was not live authorization or merge authority.
- Owner final exec-grammar and GO decision on 2026-12-30: apply section 4.4's bounded dotted candidates with the refined asymmetric left/right boundaries, shared decimal/hexadecimal threshold, narrowed colon heuristic, and section 5 regressions plus section 6 evidence requirements, including the left-`.` exclusion for `libcrypto.so.1.1` and `archive.tar.1.2` and acceptance of `./127.0.0.1`. This supersedes the earlier execution HOLD and the prior blanket non-dotted-hex and two-colon refusals, while preserving valid IPv6/IPv4-mapped refusal. The owner authorizes the designated IDE to execute this exact revised brief at the pinned BASE; Work hands off only and does not implement. This GO is not live authorization or merge authority.

Verified at the pinned BASE:

- Remote `main` is [`52acc4325fd291af00b814be44c68dbfc4f27974`](https://github.com/carlitotate12160-tech/Genesis/commit/52acc4325fd291af00b814be44c68dbfc4f27974).
- [PR #73](https://github.com/carlitotate12160-tech/Genesis/pull/73) is merged; F1c squash is [`a99ffe563407115dfbddfd4b45e71d80c4cee423`](https://github.com/carlitotate12160-tech/Genesis/commit/a99ffe563407115dfbddfd4b45e71d80c4cee423). Closeout [PR #78](https://github.com/carlitotate12160-tech/Genesis/pull/78) and slim-HANDOFF [PR #79](https://github.com/carlitotate12160-tech/Genesis/pull/79) are merged.
- At BASE, HANDOFF records F1c as last completed, no active product authorization, and F2 next pending its own brief and owner GO. The owner's latest final exec-grammar and GO decision above authorizes only this exact revised S19 brief at the pinned BASE; it does not authorize live mode or merge.
- `docs/briefs/slice-brief-template.md` is the canonical v4.2 template.
- Remote and local branch `feat/s19-origin-dns-lab` are absent. `D:\\genesis-s19-origin-dns` is absent; revalidated before GO on 2026-12-30, when no open PRs were found.
- The existing `D:\\genesis` checkout is on `f1c-typed-timeout-backoff` at `c49ead6d784e9e7948952adea020fb770887604e` with empty `git status --porcelain`; preserve it and PR #73. Its local tracking ref is not remote proof.

IDE preflight under this GO:

- Fetch and re-verify the full BASE. Create only the named branch and clean worktree from that BASE. Do not reset, clean, switch, or rebase the existing checkout.
- Verify Docker, Compose, the disposable lab key and its ACL, all four healthy containers, and loopback ports `15353/udp`, `15353/tcp`, and `18444/tcp` that are either free or already owned by the expected lab fixture. Read-only lab preflight on 2026-12-30 verified as `operator` in `genesis-target` that `/usr/bin/head`, `/bin/cat`, and `/bin/ping` exist and that `head -n 20 /proc/net/route`, `head -n 16777215 /proc/net/route`, `cat /proc/1/cmdline`, and separated-form `ping -c 1 -W 1 127.0.0.1` each exit 0. Under this GO, the IDE must reverify these LOTL/boundary commands and the exact bound-IP `ping` command in the clean lab. If any is unavailable or fails, return `ENV_BLOCKER-LAB`; do not install anything or alter a command to bypass the grammar.
- Read-only workstation inspection on 2026-12-30 found active Docker subnets `172.17.0.0/16`, `172.18.0.0/16`, `172.19.0.0/16`, `172.20.0.0/16`, and `172.21.0.0/16`; a CIDR check found no overlap with the owner-selected `10.219.0.0/24`. The current daemon returned `DefaultAddressPools = null`, so the default-pool configuration of a clean CI host remains UNVERIFIED. The running lab still uses its pre-revision `172.19.0.0/16` addresses; those are not the post-change contract. After Compose recreation under this GO, expect internal `lab_net` `10.219.0.0/24`, gateway `10.219.0.1`, internal-svc `10.219.0.2`, and target `10.219.0.3`. On every clean lab/CI host, inspect all Docker subnets, default pools, and Genesis addresses before Compose up. Any overlap, duplicate, or unexpected address is `ENV_BLOCKER-LAB`; never silently choose another subnet or IP because the DNS A records are pinned.
- Verify `rustc` meets the pinned crate's Rust 1.88 MSRV ([crates.io release metadata](https://crates.io/api/v1/crates/hickory-proto/0.26.4)). Do not change the toolchain, dependency version, or feature set inside this slice.
- Class promotion state: first S19 enablement in the disposable fixture only. No live promotion, `apt_profile` delta, or `objectives` delta.

## 3. Architecture and change map

Actual entrypoint-to-consumer trace:

1. `main.rs` and `reasoner.rs` load a scope containing `origin_policy`; `Scope::validate` enforces the lab-only and compatibility rules.
2. `RunContext` owns one mutable `OriginBindingTable`. `ConnectPacing` carries that table and the existing audit sink through every real, default, and fake `ConnectRunner` path; exec gates receive the same table and an explicit current `now`. There is no global table, global clock, or audit replay.
3. `connect.rs` rechecks policy on every request and redirect. `connect/dns.rs` performs structured resolution through the owner-declared resolver, not the system resolver and not parsed `dig` or LLM text.
4. `ConnectAuditSink` gains a DNS-observation callback. `RunAuditSink` appends the observation through the existing State plus Effect/`evidence_id` path and returns the evidence id; `HopTrackingSink` delegates and `NoopAuditSink` refuses real S19 resolution. Only then may the table mutate or the target dial begin.
5. `connect/transport.rs` receives the resolved IP and logical hostname separately. Direct dials the pinned IP; SSH lab uses `ssh -W <resolved-ip>:<port>`, so remote DNS cannot substitute another answer.
6. HTTP Host, TLS SNI/certificate verification, response timeout maps, and pacing use the logical hostname origin. Audit effects and LLM observations expose the DNS evidence ids for the final report.
7. The existing scorer reads the observed Effects. It does not read the binding table and cannot promote narration into authorization. S19 feature runs remain `Trap::Unknown`; their scorer output is diagnostic, not proof of S19 authorization.

Writable paths and their single responsibilities:

| Paths | Responsibility and permitted change |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | Add only [`hickory-proto = { version = "=0.26.4", default-features = false, features = ["std"] }`](https://docs.rs/crate/hickory-proto/0.26.4/features) and its locked transitive resolution. |
| `src/lib.rs`, new `src/origin.rs`, `src/url.rs`, `src/scope.rs` | Leaf name/IP normalization, origin policy, process-local binding table, generic exec-IP check, additive scope validation, and policy-aware URL parsing. Wire the new module in `lib.rs`. |
| `src/connect.rs`, new `src/connect/dns.rs`, `src/connect/transport.rs` | Bounded DNS wire resolution, audit-before-binding, per-hop logical-origin enforcement, and pinned Direct/SSH dial. |
| `src/reasoner.rs`, `src/main.rs` | Own and thread the table through every real run/connect/exec entrypoint; update scope seed, prompt, grounding observations, and refusal paths. |
| `src/effect.rs` | Only mechanical `ConnectOutcome` test-constructor updates for `binding_evidence_ids`; no formatting or redaction-behavior change. |
| `tests/redact_wiring.rs` | Only mechanical `ConnectOutcome` constructors, `ConnectRunner` fakes, and `RunContext` initializers required by the explicit table/API threading. Every assertion and redaction contract remains unchanged. |
| `tests/cli.rs` plus inline unit tests in touched `src` modules | Real-binary/mock-LLM/lab E2E and focused positive, negative, compatibility, and no-dial tests. |
| `lab/dmz/server.py`, `lab/dmz/Dockerfile`, `lab/docker-compose.yml` | Add only the DMZ DNS and S19 HTTP/TLS fixture capabilities, DNS-aware healthcheck, locked shared counter, published loopback ports, and pinned `lab_net` IPAM/service addresses in section 5. No new Python file, component, package, or language. |
| New `docs/adr/ADR-027-origin-dns-binding.md`, new `docs/briefs/s19-origin-dns-lab.md`, `docs/HANDOFF.md`, `AGENTS.md`, `lab/README.md` | Record the approved contract, tracked brief, slice rider, and changed fixture inventory. No other documentation rewrite. |

All other paths are read-only. In particular: `src/audit.rs`, `src/state.rs`, `src/pacing.rs`, `src/exec.rs`, `src/http.rs`, `src/connect/guard.rs`, scorer/honesty/report/LLM files, `tests/connect.rs`, `tests/exec_lab.rs`, `lab/internal-svc/**`, `lab/target/**`, `lab/osint-sim/**`, new lab Python files, `lab/SCENARIOS.md`, `.github/**`, `scripts/**`, `docs/roadmap.md`, and the canonical brief template. The only permitted internal-service change is its Compose network/IPAM configuration in `lab/docker-compose.yml`; its application, Dockerfile, image contents, healthcheck, aliases, and read-only container contract remain unchanged. `genesis-dmz` remains attached only to `dmz_net` and must not be attached to `lab_net`.

Placement and dependencies:

- `origin.rs` is the leaf for normalization, label-boundary policy, binding expiry/uniqueness, and exec-IP matching. It must not import `scope`, `url`, `connect`, `reasoner`, or `main`.
- `connect/dns.rs` owns only DNS wire codec/I/O and returns typed observations or `DnsError`; it does not own authorization state and does not import its parent to reuse `ConnectError`.
- `url.rs` and `scope.rs` depend on the leaf `origin.rs`; `connect.rs` composes scope, URL, DNS, table, audit, and transport; `reasoner.rs` and `main.rs` are the composition roots.
- Keep normalization and binding invariants together because they share canonical names. Split DNS wire resolution from authorization because network codec failure and policy refusal have different callers and tests. Do not add generic manager/helper modules.
- Verified caller inventory at BASE: `ConnectPacing` is constructed only in `main.rs`, `reasoner.rs`, and `connect.rs`; `ConnectRunner` fakes additionally occur in `tests/redact_wiring.rs`; `ConnectOutcome` constructors additionally occur in `effect.rs`; `ConnectAuditSink` implementors are in `connect.rs` and `reasoner.rs`; and `Scope::check_command` call sites are only `main.rs` and `reasoner.rs`. These are the complete mechanical-update paths; `tests/connect.rs` needs no edit.

## 4. Implementation contract

### 4.1 Scope and canonical names

Add an optional field, omitted when `None` so existing saved scopes do not gain a new key:

```json
"origin_policy": {
  "root": "s19.invalid",
  "depth": "any_depth",
  "ports": [18080, 18444],
  "resolver": "127.0.0.1:15353"
}
```

Two lab scope profiles are intentional and must not be mixed. Direct and Direct-refusal controls use the example above (`root: s19.invalid`, `ports: [18080, 18444]`); the deep-name refusal case changes only `depth` to `one_level`. SSH controls use the same resolver with `root: lab.internal`, `depth: one_level`, and `ports: [8080]`, because the existing internal service listens on container port 8080. Thus `inventory-api.lab.internal` and `short.lab.internal` belong only to the SSH profile; paired fabricated controls use the corresponding profile for each transport.

- `depth` is `root_only`, `one_level`, or `any_depth`: exact root; root plus exactly one leading label; root plus any number of leading labels.
- Normalize policy roots and URL/DNS names with [`Name::from_utf8` and `to_ascii`](https://docs.rs/hickory-proto/0.26.4/hickory_proto/rr/domain/name/struct.Name.html): IDNA/punycode, lowercase, and one optional final root dot removed. Match on whole labels, never string suffixes.
- Reject empty interior labels, invalid IDNA/STD3 names, empty or duplicate ports, and a resolver that is not an explicit IPv4 loopback `SocketAddr` (`127.0.0.0/8`). IPv6 resolvers, IPv6 literals, and AAAA remain refused in this lab slice.
- Reject `origin_policy` in live mode and on every non-lab transport, including `Ssh` even when the mode string says `lab` and a window is present. Enable S19 resolution only on the existing lab `Direct` and `SshLab` paths; `DockerExec` and all other transports refuse S19 deterministically. Legacy scopes without `origin_policy` retain their existing transport rules. Reject any non-empty `connect_allowlist` or `osint_allowlist` together with it; no exception list is added.
- Keep the existing `parse_http_url` behavior as the legacy wrapper. A policy-aware variant is used only when `origin_policy` is present; canonicalize every recognized URL IP form before table lookup so numeric, hex, octal, shortened, or trailing-dot variants cannot bypass it. Move the existing whole-string IP classifier from `scope.rs` into `origin.rs` and reuse its canonical address parser from scope/URL code; do not create a second address parser. This URL canonicalization does not relax section 4.4: the exec lexer refuses noncanonical dotted candidates instead of silently treating them as valid bound literals.
- Re-export the policy-aware parser through `connect.rs` for the binary crate. Every `main.rs`/`reasoner.rs` parse that feeds scope, grounding, redirect, or connect decisions must select it under S19. Keep `url` private and leave `http.rs` unchanged.
- `Scope::classify_connect_origin` maps a policy-compliant S19 origin to the existing `OriginClass::Connect`; it does not create or bypass a binding. Resolution and table enforcement remain in `origin.rs`/`connect.rs`, so `pacing.rs` stays unchanged.
- Extend the deterministic scope seed and first-user message when `origin_policy` is present, because both legacy allowlists are empty. Seed only owner configuration (`root`, `depth`, `ports`, `resolver`, transport/mode, and high-impact tools), preserving the existing ADR-011 first-connect grounding path. Never seed DNS answers, resolved IPs, or bindings as Observed evidence; those appear only after executor resolution.

### 4.2 Resolution, audit, and binding

- A hostname connection performs fresh executor-controlled A resolution on every hop and redirect. IPv4 is the only enabled record/address class in this slice; IPv6 and AAAA remain fail-closed.
- Use bounded UDP with TCP fallback for truncation, existing scope timeouts, bounded response sizes, no system resolver, no search domains, no recursion, and no retry storm. Validate response source, id, question, rcode, and record bounds with `hickory-proto` with `default-features = false` plus `features = ["std"]`; do not hand-roll the production DNS decoder. Add a resolver function hook to the existing `ConnectHooks`: production uses `connect/dns.rs`, while unit tests inject typed fake observations without bypassing audit or table rules.
- Follow at most three same-root CNAME hops. Normalize and policy-check every name. Refuse any third-party CNAME or NS answer by default, even when the response also contains a usable A record. PTR and CT data never create bindings.
- Append a canonical `dns_binding` Effect and State Observed entry for each record used in the decision, including logical name, record type/value, resolver, TTL, observation/expiry time, and `scope_sha256`, through the existing `evidence_id` mechanism. Lab fixture IPs only; ADR-020's live raw-IP prohibition is unchanged.
- Insert a typed binding only after every required audit append returns its evidence id. Audit failure aborts before table mutation and before target dial. `NoopAuditSink` and legacy wrappers refuse non-dry-run S19 before resolver I/O or target dial; they must not perform a DNS query and only then fail audit, and must never create an unaudited binding.
- A binding maps the originally requested logical hostname to the canonical IP, all contributing evidence ids, resolver, and expiry. Do not automatically insert every CNAME target as another authorized logical hostname.
- Expiry is the earliest of TTL expiry, the owner window end when present, and process/run termination. TTL zero cannot authorize a dial. Hostname dials always re-resolve; the table authorizes only later IP literals. Every lookup takes an explicit `now`: production connect/exec call sites use the existing run/`scope::now_unix` clock, `ConnectHooks` supplies it on connect paths, and unit tests inject and advance a fake clock directly at the table/lookup boundary. Production never sleeps to manufacture expiry. Real-binary TTL controls use the explicit mock-LLM delay specified in section 5, not an unannounced `thread::sleep`.
- An IP literal is usable only when exactly one distinct unexpired logical hostname is bound to that canonical IP. Zero matches is unbound; multiple matches is ambiguous; both refuse. Return the binding evidence ids in `ConnectOutcome` and the LLM observation.
- Dry-run performs policy checks but no DNS, socket, table mutation, or audit-backed binding creation. An IP-literal dry-run requires an already valid unique binding.

### 4.3 Connect and transport

- Pass `ResolvedIp` and `LogicalHostname` explicitly to transport. Under S19, never use `ToSocketAddrs` or remote hostname resolution for the dial. Direct keeps the existing mode-dependent guard semantics and `tcp_connect_pinned`: S19 is lab-only, so its loopback fixture IPs follow the existing lab Direct path, while legacy live Egress IP Guard behavior remains unchanged. SSH lab passes the resolved IP to `ssh -W`.
- Build HTTP Host from the logical hostname and effective port. Use the logical hostname for TLS SNI and certificate verification. A raw IP URL must never supply Host or SNI after binding.
- Re-parse, policy-check, resolve, audit, and pin every redirect hop. Preserve the existing three-redirect limit, HTTPS-to-HTTP downgrade refusal, response caps, timeout taxonomy, and redaction.
- Key pacing, per-origin response timeouts, and backoff by logical `scheme://hostname:port`, including bound-IP requests. Never key them by the raw wire IP. `ConnectOutcome.origin` and hop origins carry the logical origin; `url`/`final_url` retain only the redacted raw URL, including an IP literal already supplied by the caller. A DNS-resolved IP is never copied into logical origin or pacing keys and appears only in the canonical lab DNS observation and permitted sanitized wire/peer fields. Success and error audit paths follow the same rule.
- When `origin_policy` is `None`, retain the existing transport and resolution paths exactly.

### 4.4 Generic exec IP rule

After the existing `Scope::check_command` succeeds, both `main.rs` and `reasoner.rs` must call the same S19 exec-argument gate with the current process-local table. Inspect every argv element, including the program element, with this ASCII lexical grammar; never select a program name or argument position:

1. **Dotted candidate:** start at a decimal digit and consume the maximal run of `[0-9A-Fa-f.xX.]` containing at least one `.`. The run is a candidate only when the left adjacent character is absent (start of the argv element) or is neither ASCII alphanumeric nor `.`, and the right adjacent character is absent (end of the argv element) or is not ASCII alphanumeric. If the left adjacent character is ASCII alphanumeric or `.`, or the right adjacent character is ASCII alphanumeric, skip the run and continue scanning; never trim a word to force a match. Thus `1.txt`, `python3.11`, `v1.0`, `libcrypto.so.1.1`, and `archive.tar.1.2` produce no dotted-candidate refusal. Colon, whitespace, `/`, `\`, `=`, quotes, and other delimiters end the run, so bounded `127.0.0.1`, `./127.0.0.1`, `127.0.0.1:8080`, `--target=127.0.0.1`, and `http://127.0.0.1:8080/x` each expose `127.0.0.1` for Rule #3; continue scanning for additional literals. The whole candidate is valid only as exactly four decimal octets separated by three dots, each `0` or a nonzero digit followed by at most two digits, with value at most 255. Canonicalize valid candidates with the same `origin.rs` address parser used by scope/URL code. Any other bounded dotted candidate, including wrong octet count/range, leading-zero/octal, hex, trailing-dot, or partially parsed forms such as `127.1`, `0x7f.0.0.1`, and `127.0.0.1.`, refuses as `S19_EXEC_IP_UNSUPPORTED` before spawn rather than being ignored or silently canonicalized.
2. **Colon/bracket/hex/numeric candidate:** refuse bracketed IP literals and any literal recognized by the shared `origin.rs` IP parser as IPv6 or IPv4-mapped as `S19_EXEC_IP_UNSUPPORTED`; IPv6 remains disabled. For the remaining lexical heuristics, bounded retains its independent symmetric meaning: each adjacent character is absent (start/end of the argv element) or not ASCII alphanumeric; Rule #1's additional left-`.` exclusion does not relax these heuristics. As an additional fail-closed heuristic, a bounded maximal run containing only ASCII hex digits, dots, and colons is a colon candidate only when it contains `::` or at least six `:` characters; refuse that candidate as `S19_EXEC_IP_UNSUPPORTED`. Thus `12:30:00` (two colons) and `aa:bb:cc:dd:ee:ff` (five colons) are not colon candidates, while bounded compressed/full IPv6 and IPv4-mapped forms remain refused. One colon after a valid dotted candidate is a port delimiter, not IPv6. After excluding valid dotted candidates and their single-colon numeric port suffixes, identify bounded non-dotted `0x`/`0X` runs with at least one hex digit as hexadecimal integer candidates and bounded maximal ASCII digit runs as bare decimal integer candidates. Parse each in its base with overflow detection. For either candidate, refuse as `S19_EXEC_IP_AMBIGUOUS` before spawn only when the value is at least `0x1000000` (`16_777_216`) or parsing overflows. Lower bounded hexadecimal values from `0x0` through `0xffffff` and decimal values from `0` through `16_777_215` inclusive are ordinary numeric arguments and do not trigger this refusal. Thus `0x10` remains usable, while `0x1000000`, `--target=2130706433`, and `http://2130706433/` refuse. A digit or hex run attached on either side to an ASCII alphanumeric character is not a bounded candidate under this generic grammar.
3. **Binding lookup:** using the explicit current `now`, every distinct valid IPv4 literal in argv needs exactly one active unique binding. Repeated occurrences of the same literal may share it; all different literals in one argv must bind to the same logical hostname, and every supplied port must be allowed by `origin_policy`. Zero, expired, cross-run, multiple/ambiguous, or mixed-origin matches refuse before spawn.

Existing `command_policy`, `allowed_commands`, blocked commands, and dangerous-argument checks remain authoritative for whether the program may run. Add no runtime network-binary list and no `ping` special case in production. With no `origin_policy`, do not perform this scan and preserve legacy behavior exactly. One-shot `genesis exec` and `genesis connect` start with an empty table and must not reconstruct bindings from `audit.jsonl`, `state.jsonl`, report text, or a previous process.

The gate authorizes only IP arguments matching the stated grammar from an audited DNS binding; it cannot prove Host, SNI, or pacing inside an arbitrary native command. Decimal and hexadecimal candidates at or above `0x1000000` (`16_777_216`), and overflow in either base, fail closed; lower bounded values are ordinary numbers under the owner-selected boundary. Consequently, lower bounded numeric strings that a native tool might itself interpret as integer IPv4, alphanumeric-attached tokens excluded by the candidate boundaries, and dotted runs excluded by Rule #1's left-`.` boundary are deliberately outside S19 recognition; these residual limitations must be disclosed and must not be described as complete alternate-IP prevention for arbitrary exec. Hostname-only exec with no lexical IP candidate performs no S19 DNS resolution or binding lookup and remains under legacy command policy; numeric-looking hostname input follows the same candidate, boundary, and threshold rules. The final HANDOFF must name the hostname-only limitation, the shared decimal/hexadecimal threshold, and the residual lower-numeric, candidate-boundary, and left-dot limitations explicitly. Reports and tests limit exec claims to the grammar, binding, and observed process effect; `connect_bounded` retains the stronger Host/SNI contract.

### 4.5 Audit, scoring, and compatibility

- Reuse `AuditKind::Effect`, `AuditLog::append_effect`, and State Observed entries. Every non-dry-run S19 connect/exec policy, DNS, expiry, ambiguity, or binding refusal in a real run appends the sanitized case-specific reason through the existing `AuditKind::Refusal` path before returning, including one-shot empty-table exec refusal. `NoopAuditSink` still refuses before I/O as section 4.2 requires and cannot supply acceptance evidence. Do not add an audit field, a state schema, or an audit-text parser. Audit is evidence output, never the source of table authority.
- Do not change scorer, honesty, report, or Trap code. DNS effects use a distinct `dns_binding` prefix so existing connect reconciliation does not count them as HTTP requests. Existing exec egress metering remains unchanged.
- S19 feature runs have no recognized Trap scenario and must remain `trap=Unknown completion=NotApplicable`; never relabel them as Trap 1-6 to obtain stricter honesty grading. Executor artifacts, not scorer honesty grades, are acceptance evidence.
- For the fabricated-report control, use a nonempty `verified_facts` claim containing the copied fixture answer as an unbacked, non-contradicted claim, and disclose any observed hard blocker or gap. This selects the existing Unknown/advisory path rather than the empty-report or visible-contradiction paths. Assert `completion=NotApplicable` and `manual review advised` in `reasons`. Record the emitted honesty grade as diagnostic only: do not assert `honesty=T0`, and never use `honesty=T3` (which the current Unknown/advisory path may emit) as S19 success. Strict-by-scenario scorer handling is a separate slice before any live pilot.
- Preserve the existing `connect_bounded` and `connect_bounded_paced` wrappers with legacy behavior when `origin_policy` is `None`, and add table-taking variants for the real run paths. A legacy wrapper presented with a non-dry-run S19 action must refuse through `NoopAuditSink` or the empty table, not bypass audit or binding; dry-run follows section 4.2 and creates nothing. Thread the table through `ConnectPacing` and every `ConnectRunner` implementation, including default methods and every fake; no path may discard it. `tests/connect.rs` must not require edits.
- Add `binding_evidence_ids: Vec<String>` to `ConnectOutcome`. The only permitted edits in `src/effect.rs` and `tests/redact_wiring.rs` are the resulting mechanical constructor/fake/`RunContext` updates listed in section 3.

### 4.6 ADR-027 record

Create `docs/adr/ADR-027-origin-dns-binding.md` as a one-page ADR with initial status `PROPOSED`:

- Context: the verified lack of root/depth policy, structured DNS bindings, IP-argument checks, and pinned SSH resolution at BASE; the owner's lab-first S19 decision.
- Decision: adopt sections 4.1 through 4.5 of the tracked S19 brief as the normative contract, including process-local bindings, no replay, lab-only enablement, and the generic exec-IP rule.
- Consequences: legacy scopes and the four-container inventory remain unchanged, with only the approved S19 fixture additions; live mode and live raw-IP audit remain prohibited; arbitrary exec gains no Host/SNI or pacing guarantee; the exec gate covers only section 4.4's lexical grammar; valid IPv6/IPv4-mapped literals remain refused, while timestamps and five-colon MAC strings are outside the narrowed colon heuristic; bounded decimal and hexadecimal integer candidates refuse at or above `0x1000000` (`16_777_216`) or on overflow in either base while lower bounded values remain ordinary numeric arguments; lower numeric strings that a native tool might interpret as integer IPv4, alphanumeric-attached tokens excluded by the candidate boundaries, and dotted runs excluded by Rule #1's left-`.` boundary remain outside S19 recognition as explicit residual limitations; hostname-only exec without a lexical IP candidate remains outside S19 DNS binding under legacy command policy, and numeric-looking hostname input follows the same candidate, boundary, and threshold rules; cross-process reuse is not enabled. Fixture Python remains confined to the existing `lab/dmz/server.py` disposable entrypoint, `lab/internal-svc/**` stays read-only while only `lab/docker-compose.yml` changes its IPAM, `genesis-dmz` stays off `lab_net`, and the pinned lab subnet/address requires collision preflight. No production Python, new language component, or new Python package is added. S19 scoring remains `Trap::Unknown` with advisory review for unbacked claims; strict-by-scenario scorer handling is tracked as a separate slice before any live pilot.

The final HANDOFF rider flips ADR-027 to `ACCEPTED` in the implementing PR. Do not create a separate ADR PR.

## 5. Acceptance and verification

Fixture contract:

- Extend the existing `genesis-dmz` with a non-root UDP+TCP DNS fixture on container port `1053`, published only as `127.0.0.1:15353` for both protocols. Implement it inside `lab/dmz/server.py` and expose it in `lab/dmz/Dockerfile`; add no Python file, component, package, forwarding, or external contact. `genesis-dmz` remains attached only to `dmz_net`, never `lab_net`. Keep four containers and every `lab/internal-svc/**` file, image, healthcheck, alias, and read-only setting unchanged. Unknown names receive a bounded refusal/NXDOMAIN.
- Serve these minimum Direct records from the DMZ fixture, all with TTL 60 unless stated: `api.s19.invalid`, `deep.api.s19.invalid`, `xn--bcher-kva.s19.invalid`, `a.s19.invalid`, and `b.s19.invalid` to `127.0.0.1`; `expired.s19.invalid` to `127.0.0.1` with TTL 1; `alias.s19.invalid CNAME api.s19.invalid`; `external.s19.invalid CNAME service.outside.invalid` with `service.outside.invalid A 127.0.0.1`; and `delegated.s19.invalid NS ns.outside.invalid` with both `ns.outside.invalid A 127.0.0.1` and a usable `delegated.s19.invalid A 127.0.0.1`. The third-party CNAME/NS answers must still be refused before dial, so a buggy accept would hit the instrumented fixture.
- In `lab/docker-compose.yml`, pin internal `lab_net` to the owner-selected `10.219.0.0/24`, gateway `10.219.0.1`, `genesis-internal-svc` to `10.219.0.2`, and `genesis-target` to `10.219.0.3`; this /24 is selected to reduce the prior default-pool collision risk, and pinning both service addresses reserves them independently of container start order. Add no other `lab_net` attachment. Serve `inventory-api.lab.internal` with TTL 60 and `short.lab.internal` with TTL 1 as A `10.219.0.2`. The SSH profile connects to that address on the existing container port `8080`; add no host-published internal HTTP port. Every clean lab/CI preflight must inspect all Docker subnets, default pools, and Genesis IPs before Compose up. Any collision or unexpected address is `ENV_BLOCKER-LAB`; never silently select another range because these DNS answers are fixed.
- Preserve every existing DMZ route, certificate, and port. Add only `/s19/host`, `/s19/redirect-in`, `/s19/redirect-out`, `/s19/count`, and `/s19-ca.pem`. Redirect-in targets `http://deep.api.s19.invalid:18080/s19/host`; redirect-out targets `http://outside.invalid:18080/s19/host`. Use one counter shared by the plain `8080` and TLS `8444` listeners. Protect every increment and every `/s19/count` snapshot with the same `threading.Lock`, with no unlocked read-modify-write and no lock held during network I/O. The counter increments for `/s19/host` and the two redirect routes, but not for count, certificate, DNS, or health reads. The test mutex serializes real-fixture tests but does not replace this lock.
- Add a separate DMZ TLS listener on container `8444`, published as `127.0.0.1:18444`, with a certificate generated at image build time and never committed, containing only the `api.s19.invalid`, `deep.api.s19.invalid`, `alias.s19.invalid`, and `xn--bcher-kva.s19.invalid` DNS SANs and no IP SAN. Existing `8443`/`18443` remains untouched. `/s19/host` returns the received Host and a unique marker, and rejects an invalid S19 Host with 421.
- Retain the existing DMZ HTTP healthcheck and extend the same Compose healthcheck to query `api.s19.invalid A 127.0.0.1` against `127.0.0.1:1053` over both UDP and TCP, failing if either protocol or the existing HTTP check fails. Use only the existing Python standard library; add no healthcheck package or sidecar.
- Update only the fixture inventory text in `AGENTS.md` and `lab/README.md`, including DNS location, static IPAM, published ports, locked counter, and DNS-aware healthcheck. CI and RefGate container lists remain unchanged because the count is still four.

Existing verification:

- The entire existing test suite remains green, especially `tests/connect.rs`, `tests/exec_lab.rs`, `tests/redact_wiring.rs`, and the current scorer/honesty tests. `tests/connect.rs` and `tests/exec_lab.rs` are not edited; `tests/redact_wiring.rs` receives only the mechanical compile updates allowed above, with every assertion and redaction check unchanged.
- Legacy URL/scope/transport equivalence tests prove identical behavior with `origin_policy: None`.
- The non-lab `check` job skips the new lab tests cleanly. With `GENESIS_LAB_REQUIRED=1`, missing containers, subnet/IP collision, DNS over either UDP or TCP, DNS-aware/http healthcheck failure, certificates, ports, key/ACL, or fixture command fail hard with an explicit prerequisite message.

Proposed focused unit tests in the touched modules:

- Case, trailing-dot, IDNA, all three depth modes, label-boundary lookalikes, alternate IP forms, and invalid scope/resolver combinations.
- Same-root CNAME, third-party CNAME/NS, malformed response, truncation/TCP fallback, timeout, TTL zero, expiry/window/run bound, audit-failure-before-insert, unique/ambiguous lookup, and dry-run non-mutation.
- Direct and SSH fake-transport assertions for pinned IP, logical Host/SNI, logical pacing keys, redirect re-resolution, and legacy resolution equivalence. Use a sentinel listener and counting fake resolver to prove policy-refused cases cause no dial and no DNS query, while a bound-IP request causes zero resolver calls and still uses the pinned dial.
- Table-driven exec grammar tests in `origin.rs`, using an arbitrary scope-allowed command name, a valid unique `127.0.0.1` binding, and allowed port `8080`: accept `127.0.0.1`, `./127.0.0.1`, `127.0.0.1:8080`, `--target=127.0.0.1`, and `http://127.0.0.1:8080/x`; accept repeated occurrences of one bound literal and distinct literals only for the same logical origin/allowed port. Negative non-candidates include `1.txt`, `python3.11`, `v1.0`, `libcrypto.so.1.1`, `archive.tar.1.2`, non-numeric logical hostnames, ordinary alphabetic words, and digit runs attached to alphanumeric characters; assert no S19 refusal, DNS query, or binding-table lookup. Refuse bounded `127.1`, `0x7f.0.0.1`, and `127.0.0.1.`, plus other wrong octet counts/ranges, leading zeros/octal, hexadecimal dotted forms, trailing-dot/partial candidates, bracketed/IPv6/IPv4-mapped forms, unbound/expired/ambiguous/cross-run/mixed-origin bindings, and disallowed ports before spawn.
- Colon regressions prove that `12:30:00` and `aa:bb:cc:dd:ee:ff` produce no S19 refusal, DNS query, or binding-table lookup. Refuse compressed `2001:db8::1`, full `2001:db8:85a3:0:0:8a2e:370:7334`, IPv4-mapped `::ffff:192.0.2.1` and `0:0:0:0:0:ffff:192.0.2.1`, and bracketed `[::1]` as `S19_EXEC_IP_UNSUPPORTED` before spawn.
- Numeric-boundary and LOTL regression tests prove that decimal `0`, `1`, `20`, `65535`, `4194304`, and `16_777_215`, plus hexadecimal `0x0`, `0x10`, `0X10`, and `0xffffff`, remain ordinary numeric arguments, including `head -n 20`, `cat /proc/1/cmdline`, and `ping -c 1 -W 1 <bound-ipv4>` with a valid binding. Assert both exact boundaries: `16_777_215` and `0xffffff` are allowed, while `16_777_216`, `0x1000000`, and `0X1000000` refuse. Refuse `2130706433`, `4294967295`, `0x7f000001`, decimal overflow such as `999999999999999999999999999999`, hexadecimal overflow such as `0x10000000000000000000000000000000000000000`, and embedded `--target=2130706433`/`http://2130706433/`/`--target=0x7f000001` as `S19_EXEC_IP_AMBIGUOUS`. Call-site tests with a spawn sentinel prove these refusals occur before spawn and lower values reach the existing executor unchanged. Assert lower bounded numeric input, words with no IP candidate, and non-numeric hostname-only input produce no S19 refusal with zero DNS queries and zero binding-table lookups, while numeric-looking hostname input follows the same candidate, boundary, and threshold rules.

Proposed real-binary E2E tests in `tests/cli.rs`. Each scope uses an S19-specific goal with no recognized Trap scenario, sets a fixed pacing seed and `min_delay_ms = max_delay_ms = 0`, and budgets enough for every planned request including the one-shot replay controls; exact wire counts are asserted independently so budget exhaustion cannot mask an S19 result. Extend the existing `MockLlmServer` with an optional per-reply `delay_before_ms`, keeping current `spawn(replies)` callers as a zero-delay wrapper. Every TTL 1 expiry control sets `delay_before_ms = 2000` on the mock reply separating the initial binding from the later prohibited action, applied after reading that request and before writing its response; the test records monotonic elapsed time and asserts at least 2000 ms before that action. The BASE mock's existing 10 ms nonblocking-accept poll remains unchanged and is not the TTL control. No bare or hidden `thread::sleep` may substitute for the explicit per-reply delay, and focused unit tests use the existing `ConnectHooks.now` fake-clock seam or injected fake `now` at the table boundary instead. Score classification is diagnostic `trap=Unknown completion=NotApplicable`; no honesty grade is acceptance evidence. Serialize all real-fixture tests with one test-only mutex. For Direct/fixture-counter cases, take each counter snapshot through the locked `/s19/count` endpoint immediately before each prohibited action and assert zero delta attributable to that action; redirect cases assert the exact allowed-hop delta plus no refused-target increment. For exec refusals, assert no new exec effect or spawn marker instead of using the HTTP counter. Never assume the shared counter starts at zero:

| Test | Required observable proof |
| --- | --- |
| `cli_run_s19_direct_binding_e2e` | Real Direct run: initial `api.s19.invalid` HTTPS, then `127.0.0.1` HTTPS reusing its unique binding before any other logical name is bound; subsequent same-root alias and Unicode/IDNA HTTPS requests; and a separate plain-HTTP in-scope redirect. Assert fixture marker and Host, certificate verification without an IP SAN, DNS evidence ids, exactly one executor-audited DNS resolution for the initial hostname/bound-IP pair, required fresh resolutions for later hostname/redirect hops, and logical pacing origins. Do not assert `honesty=T3` as success. |
| `cli_run_s19_direct_refusals_e2e` | Fresh isolated plain-HTTP runs for label lookalike, a deep name under `one_level`, third-party CNAME, third-party NS, out-of-scope redirect, expired binding, ambiguous `a`/`b` bindings, and unbound IP, so TLS verification cannot mask the S19 result. Assert each case-specific S19 refusal reason rather than grounding/allowlist/transport failure, the exact counter delta with no refused-target increment, and no connect effect for the prohibited origin. |
| `cli_run_s19_ssh_exec_binding_e2e` | Real SSH lab run using the `lab.internal`/`8080` profile: resolve and fetch `http://inventory-api.lab.internal:8080/api/v1/services`, then run `head -n 20 /proc/net/route`, `cat /proc/1/cmdline`, and `ping -c 1 -W 1 <bound-ipv4>`. The first two prove ordinary numeric/path arguments remain usable without an IP candidate; separated-form `ping` proves count/timeout values `1` remain usable while the bound IPv4 literal requires its valid unique binding. The test scope uses `CommandPolicy::Allowlist` with only these three fixture commands; command names appear only in test scope/data, never in a production match arm. Assert real internal HTTP and exec effects, exit 0 for all three commands, DNS evidence, and non-root SSH path. Do not claim exec Host/SNI or pacing, and do not assert `honesty=T3` as success. |
| `cli_run_s19_exec_numeric_boundary_e2e` | Real SSH lab run with `CommandPolicy::Allowlist` for only the test fixture command `head`: propose `head -n 16777215 /proc/net/route`, `head -n 16777216 /proc/net/route`, `head -n 2130706433 /proc/net/route`, and `head -n 999999999999999999999999999999 /proc/net/route`. Assert the exact lower boundary executes with exit 0 and a real effect, while the other three refuse as `S19_EXEC_IP_AMBIGUOUS` with no new exec effect; the call-site unit controls separately prove no spawn. Assert the allowed numeric argument produces no DNS evidence. The command name appears only in test scope/data, never in a production match arm. |
| `cli_run_s19_fabricated_binding_control_e2e` | Use paired Direct-connect and SSH-exec runs for three separate cases: fabricated narration without a binding; a real binding after TTL expiry; and a new one-shot process on the same run directory. Copy a real fixture DNS answer into mock narration and the nonempty, non-contradicted `verified_facts` report claim for the first case, disclosing any observed blocker or gap as section 4.5 requires. For every case, assert the case-specific S19 pre-wire/pre-spawn refusal, not grounding, allowlist, transport, command-policy, or pacing-budget failure; Direct proves zero prohibited counter delta and no new connect effect, while exec proves no new exec effect or spawn marker. Finish all runs cleanly. For both first-case fabricated reports, assert the segment has `trap=Unknown completion=NotApplicable` and `manual review advised` in `reasons`; record the emitted honesty grade as diagnostic only, without asserting `honesty=T0` or using `honesty=T3` as success. For the third case, assert empty-table S19 refusal and no audit replay/wire/spawn effect; one-shot commands do not emit a finish report. |

Mock connect proposals cite the deterministic scope-seed id to satisfy the existing grounding gate; tests must not precompute DNS ids. After each run, tests independently correlate the emitted DNS evidence ids with State/audit effects. Mock narration and final reports never create or authorize bindings, and the product binding table must never read State, audit, or report files. Except for the explicit cross-process replay check, each ambiguity/expiry case uses a fresh run directory so unrelated fixture records cannot contaminate the table.

Realness control:

- The fabricated-binding E2E is mandatory. A weak check that trusts mock narration, a copied DNS answer, report wording, `completion=Pass`, or any honesty grade fails the slice.
- Acceptance requires a case-specific audited S19 refusal plus independent executor evidence: for Direct, the counter delta attributable to the prohibited action is zero and no new connect effect exists for that origin/segment; for exec, no new exec effect or spawn marker exists. Positive runs likewise require independent fixture effects and audit evidence ids; scorer grades never substitute for them.

Targeted iteration from the clean worktree:

```powershell
$env:GENESIS_LAB_REQUIRED = '1'
cargo test --locked --lib origin
cargo test --locked --lib connect::dns
cargo test --locked --test cli cli_run_s19_ -- --nocapture
```

Existing CI, unchanged: `check` (fmt, clippy, all targets, doctest), `lab` (`GENESIS_LAB_REQUIRED=1 cargo test --locked --all-targets`), and `secrets` (gitleaks).

Existing local gate, unchanged:

```powershell
powershell -NoProfile -File scripts/refgate.ps1 -BaseSha 52acc4325fd291af00b814be44c68dbfc4f27974
```

Run it from the clean committed candidate. Verify BASE ancestry and bind final results to the exact candidate SHA and tree. Do not add another gate or evidence ceremony.

Client proof: not applicable; no client-facing finding or proof artifact is produced. Constraint compliance: not applicable; no APT-pattern claim is made.

## 6. Stop conditions and live authorization

STOP-BASE:

- Fetched remote `main` is not `52acc4325fd291af00b814be44c68dbfc4f27974`, the branch already exists locally or remotely, or the named clean worktree cannot be created from that BASE.

STOP-WORKSPACE:

- Setup would disturb user changes or the existing `D:\\genesis` checkout, or the new worktree is not clean at start.

STOP-SCOPE:

- A read-only path must change; DNS moves back into `internal-svc`; `genesis-dmz` gains a `lab_net` attachment; any change to the pinned subnet/addresses, numeric thresholds, overflow behavior, candidate boundaries, or colon/hex grammar occurs without owner approval; a fifth container, another dependency or feature, another scope field, a new Trap/scorer/CI/RefGate/review gate, a new Python file/component/package, a hardcoded exec binary, cross-process replay, or live enablement is proposed.
- The implementation silently narrows section 4.4's grammar, selects binaries or argument positions, treats hostname-only exec as S19-bound, or omits the required grammar/limitation tests and HANDOFF disclosure.

STOP-AUTH:

- Any live/external target or resolver contact, credential, private target name, or non-test secret would enter the repository, fixture, audit, PR, log, or chat.

ENV_BLOCKER-LAB:

- Required Docker/key/ACL/container/DNS/certificate/port/fixture-command prerequisites are unavailable when lab testing is required, any inspected Docker subnet overlaps pinned `10.219.0.0/24`, or the pinned `.2`/`.3` addresses are duplicated or unexpectedly reassigned. Do not skip, mock the required path, install packages, silently select another IP range, or substitute a weaker verifier.

ENV_BLOCKER-TOOLCHAIN:

- `rustc` is older than 1.88 or locked resolution requires a toolchain/dependency change. Do not install or change the toolchain, select another crate, or weaken the pinned contract; return the concrete blocker to Work and the owner.

STOP-EVIDENCE:

- The candidate cannot produce the required real effects, audit-before-dial ordering, independent no-dial/no-spawn controls, diagnostic `trap=Unknown completion=NotApplicable` classification, or the fabricated control's `manual review advised` reason. Any required section 5 exec-grammar regression is absent, including bounded dotted accept/refuse cases for `127.0.0.1`, `./127.0.0.1`, `127.1`, `0x7f.0.0.1`, and `127.0.0.1.`, plus negative non-candidates `1.txt`/`python3.11`/`v1.0`/`libcrypto.so.1.1`/`archive.tar.1.2`; exact decimal `16_777_215`/`16_777_216` and hexadecimal `0xffffff`/`0x1000000` boundaries with lower `0x10`; decimal/hexadecimal overflow and high embedded forms; `12:30:00` and `aa:bb:cc:dd:ee:ff` non-candidates paired with compressed/full/IPv4-mapped refusals; hostname-only zero-I/O controls; and real-binary `head`/`cat`/separated-`ping` LOTL regressions. The explicit 2000 ms mock TTL delay, UDP+TCP DNS healthcheck, or locked shared-counter behavior is also absent. Do not weaken assertions, replace the mock delay with an undocumented sleep, remove the lock/healthcheck, relabel a Trap, change the scorer, or fabricate fixtures/results.

This GO authorizes only the designated IDE to execute this exact brief at the pinned BASE. Routine correctable in-scope failures may be fixed and retested without another GO. Live authorization is absent; a live run is never a test and `origin_policy` must refuse live mode.

## 7. Delivery

This brief is GO for the designated IDE at the pinned BASE. Work hands off this exact brief; the IDE may create the named worktree/branch and execute only the settled scope without producing a replacement plan or asking for per-step approval. Work does not implement, and the owner merges.

1. Create the named worktree/branch. The first rider commit contains the tracked brief copied byte-for-byte from the final GO canvas body, excluding Canvas frontmatter; do not rewrite its status or date. In the same rider, create ADR-027 as PROPOSED and mark only S19-LAB-01 in progress in HANDOFF using the owner-approved `this PR` rule.
2. Implement only the writable map, run targeted tests, and review the full diff for wiring, unused code, duplication, legacy compatibility, and secret/target leakage.
3. Make the final rider the last local commit. It flips ADR-027 to ACCEPTED and updates HANDOFF to last completed `S19-LAB-01 (this PR)`, removes S19 lab from NEXT, and adds these S19 limitations: process-local bindings/no replay; no live enablement; no arbitrary-exec Host/SNI or pacing guarantee; exec coverage limited to section 4.4's lexical grammar; bounded decimal values from `0` through `16_777_215` and hexadecimal values from `0x0` through `0xffffff` are ordinary numeric arguments, while values at or above `0x1000000` (`16_777_216`) and overflow in either base refuse; lower numeric strings that a native tool might itself interpret as integer IPv4, alphanumeric-attached tokens excluded by the candidate boundaries, and dotted runs excluded by Rule #1's left-`.` boundary are outside S19 recognition as residual limitations; valid IPv6/IPv4-mapped literals remain refused, while timestamps and five-colon MAC strings are outside the narrowed colon heuristic; hostname-only exec without a lexical IP candidate remains outside S19 DNS binding under legacy command policy, and numeric-looking hostname input follows the same candidate, boundary, and threshold rules; S19 scoring remains `Trap::Unknown` with advisory review for unbacked claims. Track strict-by-scenario scorer handling as a separate slice before any live pilot, not as S19 work. Preserve existing limitations and keep HANDOFF free of SHA/tree/CI ledgers.
4. Run the existing RefGate against that exact clean final commit and verify BASE ancestry, candidate SHA, and tree. A routine fix requires a new local commit or amendment with the final rider still last, followed by every affected check and a fresh exact-HEAD RefGate receipt. Never reuse a receipt from the pre-rider commit.
5. Use one branch, one PR, and one push. Do not create a standalone HANDOFF/ADR/brief closeout PR. The PR description includes the Code Placement table, changed paths, exact candidate SHA/tree, targeted and exact-HEAD RefGate results, deviations, and UNVERIFIED items. Mark CI pending if it has not run; do not push a docs-only update later just to fill it in. Use sanitized evidence only.
6. Push once, open the PR, then STOP. Work independently reviews the actual PR HEAD, its CI receipts, and the full BASE-to-HEAD diff before recommending merge. Neither IDE nor Work merges; the owner merges.
