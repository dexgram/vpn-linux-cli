# Rust best practices for DexGram VPN

This guide is for contributors and coding assistants working on DexGram VPN.
When a command fails, we should be able to tell the user what changed, what
is still running or in effect, and how to recover.

Before writing a patch, read the [coding conventions](#coding-conventions)
and [forbidden practices](#forbidden-practices). The
[code review example](#a-code-review-example) shows how to spot shortcuts
in a function that already works. Use the [review checklist](#review-checklist)
before submitting a change.

## Before you start

1. **Confirm the scope.** Identify the expected result, the behavior that
   must stay compatible, and any local changes you need to preserve. For a
   review-only request, report findings with file locations and leave the
   files untouched.
2. **Trace the request.** Start at the CLI command or public API. Read the
   callers, tests, and failure paths. Check assumptions against the code,
   including suggestions from an AI assistant.
3. **Establish a baseline.** Run the relevant tests before editing production
   code. Record any existing failures so you can spot regressions.
4. **Fix one cause at a time.** Make the smallest change that solves the
   problem for every affected caller. Review the diff and rerun the relevant
   tests after each step.
5. **Report what you verified.** Describe the change, the checks you ran,
   and any remaining limitations. Include the command that reproduces a
   failure.

**When working with an AI assistant**, agree on the scope and who will handle
Git. The assistant should state its assumptions and distinguish commands it
ran from commands it recommends. If the contributor is handling Git, the
assistant should provide the commands without running them. Keep real
secrets out of conversations and examples.

### Where to look

The [workspace](../README.md#rust-workspace) separates the shared library
in [`crates/dexgram-core`](../crates/dexgram-core) from the Linux client in
[`crates/dexgram-cli`](../crates/dexgram-cli). The
[CLI support library](../crates/dexgram-cli-support/src) contains shared
input, transport, JSON and engine configuration. See the [native CLI
checks](native-cli.md#build-and-test-from-source) for Windows and macOS.
Paths in the table are relative to the corresponding crate's `src/` directory.

| Topic | Shared core | Linux CLI | Shortcut to avoid |
|---|---|---|---|
| [Destinations](#arguments-and-server-selection) | `catalog.rs` | `cli.rs`, `main.rs` | Hardcoding an exception for one city. |
| [Types and ownership](#rust-style-and-readability) | `lib.rs` | `config.rs` | Cloning a collection to get past the borrow checker. |
| [Errors](#error-handling) | `api.rs` | `api.rs`, `diagnostic.rs` | Turning an error into an empty result. |
| [Accounts and profiles](#accounts-and-profiles) | `lib.rs`, `api.rs` | `profile.rs`, `private.rs`, `service.rs` | Treating an unreadable file as missing. |
| [Networking](#tunnels-dns-and-the-firewall) | `api.rs` | `tunnel.rs`, `dns/`, `firewall/` | Reporting a connection as soon as the process starts. |
| [Shutdown and cleanup](#processes-threads-and-cleanup) | `Session` in `api.rs` | `control.rs`, `systemd.rs`, `tunnel.rs` | Cleaning up only on success. |
| [Maintenance](#repository-maintenance) | Library and tests | Both binaries, library and tests | Suppressing warnings or deleting code without checking build configurations. |

Keep `dexgram-core` portable. The core owns the API contract, account and
device validation, and server selection. The host implements `Transport`,
supplies the device ID and decides how to present errors. Keep command
syntax, environment variables, storage paths, OS APIs and privileged
operations in the client. A change to a shared rule belongs in the core
with a test that can run independently of the Linux packages.

## Forbidden practices

**Request changes if a patch does any of the following, even when CI passes.**
These rules apply equally to handwritten and generated code. Point to the
offending line, explain what can go wrong, and describe the smallest fix.
See [patterns that need context](#patterns-that-need-context) for legitimate
uses of some of the same Rust constructs.

### Everyday coding shortcuts

| Reject in review | How to fix it |
|---|---|
| Names like `process_data`, `do_stuff`, `tmp2`, or `handle_new` that hide the operation or its effects. | Name the action and the data it affects. A reader should know whether `check_destination` or `start_connection` starts the engine. |
| Copying a function into `connect_v2` or `connect_fixed`, then changing one branch. | Find the rule that differs. Keep one implementation of the shared behavior and test both paths. |
| Appending another `else if` to undo a decision made three branches earlier. | List the valid states, reject invalid input early, and make the decision once. |
| Calls such as `connect(true, false, true)` whose meaning depends on memorizing argument order. | Use named options for independent settings and an enum for exclusive modes. |
| Treating `""`, `-1`, or `0` as an undocumented “missing” value. | Return `Option<T>` for absence. Keep a sentinel only where the protocol defines it, such as port zero for automatic allocation. |
| Using `split(':').collect::<Vec<_>>()[1]` to get the port of a numeric socket address. | Parse a `SocketAddr` and call `port()`. Cover a malformed address and a bracketed IPv6 address. |
| Using `map` for side effects and discarding the lazy iterator. | Use a `for` loop and propagate each failure. An unconsumed iterator performs no work. |
| Calling `.clone()`, `.to_string()`, or `.collect()` repeatedly just to satisfy a helper's signature. | Check the helper first. It may only need a slice, a string reference, or an iterator. |
| Making a field `pub` so a caller can skip validation, or deriving `Default` to construct an invalid object and fill it in later. | Keep the invariant in a constructor or a fallible conversion. Expose the smallest operation the caller needs. |
| Leaving a broken implementation in comments, a `TODO` in place of required behavior, or a “temporary” branch that skips a check. | Complete the behavior and test it. Remove obsolete code once its callers and build configurations have been checked. |

### A code review example

Suppose a caller needs the exact spelling of a domain as it appears in
the catalog. The two examples below isolate that lookup. In the client,
reuse the matching logic in `crates/dexgram-core/src/catalog.rs`.

**Reject this implementation.** The name hides the purpose. The signature
requires two specific container types. Each comparison allocates two
lowercase strings, and a match costs another copy. The caller has to guess
what an empty string means.

```rust
fn get_data(data: &Vec<Server>, s: &String) -> String {
    let mut tmp = String::new();
    if data.len() > 0 {
        for i in 0..data.len() {
            if data[i].domain.to_ascii_lowercase() == s.to_ascii_lowercase() {
                tmp = data[i].domain.clone();
                break;
            }
        }
    }
    tmp
}
```

**Prefer a borrowed result.** Iteration already handles an empty slice.
`find` stops at the first match and returns `None` if there is no match.

```rust
fn find_domain<'a>(servers: &'a [Server], requested: &str) -> Option<&'a str> {
    servers
        .iter()
        .map(|server| server.domain.as_str())
        .find(|domain| domain.eq_ignore_ascii_case(requested))
}
```

Here `'a` ties the result to the catalog. The caller can drop the search
string immediately. The ASCII comparison is appropriate for validated
domains. City names such as `Québec` require Unicode-aware matching.

### Hiding errors or reporting false success

| Reject | Required behavior |
|---|---|
| Using `unwrap()`, `expect()`, `panic!`, `unreachable!`, or an assertion to handle bad input, a missing file, or a failed system call. | Return a useful error. Treat input from the CLI, API, kernel, and engine as fallible. |
| Discarding a required result with `let _ =`, `.ok()`, `if let Ok`, `Err(_) => continue`, `filter_map(Result::ok)`, or `flatten()` on an iterator of results. | Handle the failure or propagate it. If individual records may be skipped, define what happens when none survive. |
| Replacing a failed read with `unwrap_or_default()`, an empty collection, or a made-up value. | Distinguish absence from failure. Apply a documented default only to the state it covers. |
| Erasing a cause the caller needs with `map_err(\|_\| ...)`, or parsing an error's display text when a typed error is available. | Preserve the error type and context. Redact sensitive details before displaying the error. |
| Logging a failure and returning `Ok(())`, or claiming success because a child process spawned. | Verify the promised outcome, including exit status or readiness. Report a failed recovery alongside the original failure. |

**Consider a lockdown preference lookup.** `State::preference` returns
`Result<Option<bool>>`. A missing override means the service default applies.
A read error means we do not know which policy the user chose.

```rust
// Forbidden. A read error silently reports lockdown as off.
let enabled = state.preference().ok().flatten().unwrap_or(false);
```

```rust
// Correct when reading the effective setting. Only absence uses the default.
let enabled = state.preference()?.unwrap_or(default.lockdown);
```

Startup and shutdown also have to preserve protection on failure. Follow
the ordering in `crates/dexgram-cli/src/firewall/mod.rs` on both paths.

### Bypassing Rust's guarantees

| Reject | Required behavior |
|---|---|
| Adding `unsafe` code or weakening `unsafe_code = "forbid"`. | Use safe Rust and the project's existing system interfaces. |
| Using `Box::leak`, `mem::forget`, or a fabricated `'static` lifetime to escape an ownership problem. | Name the owner and keep it alive for the required scope. Make cleanup explicit. |
| Cloning a whole catalog, boxing a value, or adding `Rc<RefCell<_>>` or `Arc<Mutex<_>>` solely to silence the borrow checker. | Shorten the borrow, move the value, or borrow the part you need. Identify the actual owners before introducing sharing. |
| Indexing unchecked external data, slicing UTF-8 at arbitrary byte offsets, or narrowing an untrusted integer with `as`. | Check bounds, parse the expected shape, and use `TryFrom` when a value may be out of range. |
| Truncating a credential, packet, or log record and accepting the prefix as complete. | Bound input size and reject the invalid record. Keep partial log lines from triggering connection events. |
| Putting a required operation inside `debug_assert!` or making validation depend on `cfg(debug_assertions)`. | Run the operation and handle its result in release builds too. |

### Shortcuts in application logic

- **No hardcoded fixes for individual inputs.** A branch for `"Paris"`,
  a provider hostname, a developer's home directory, or a test fixture
  leaves the original bug in place. Fix the general rule and test a second
  input that exercises it.
- **No conflicting sources of truth.** Do not duplicate selection rules
  across commands, keep a second mutable copy of connection state, or use
  several flags that allow mutually exclusive modes to be active together.
- **No catch-all success branches.** A wildcard such as `_ => Ok(())`
  must never approve an unknown service state or firewall response. Match
  the allowed states explicitly and report unexpected input.
- **No silent changes of intent.** Never replace a rejected destination
  with automatic selection, switch away from a pinned server, or overwrite
  a concurrent profile edit to make a retry succeed.
- **No hidden side effects.** A parser or validator must not register a
  device, start a tunnel, rewrite a profile, or change firewall rules.
  Keep these operations visible at the call site.
- **No speculative layers.** Reject pass-through managers, traits, builders,
  macros, and wrappers that only rename an existing operation. A new
  abstraction should enforce a rule, isolate a real dependency, or remove
  repeated decisions.

### Unnecessary work and hidden limits

| Reject | Required behavior |
|---|---|
| `servers.clone().into_iter().find(...)` when the caller only reads a match. | Use `servers.iter().find(...)`. If ownership is required, clone just the match. |
| Building a temporary `Vec` solely to check whether a match exists, or sorting all records just to find the minimum. | Use `any` or `min_by_key` when the rest of the results and their order are irrelevant. |
| Converting a typed value to text and parsing it back to pass it between modules. | Pass the typed value. Convert at the CLI, file, or protocol boundary. |
| Reading an unbounded stream into memory, or copying a complete buffer on every iteration without a consumer for the copy. | Enforce a size limit while reading. Process borrowed slices or reuse a buffer. |
| Inventing a timeout, retry count, or buffer size to make a failing case disappear. | Identify the constraint, name the limit and its units, and cover the boundary in a test. |

### Races, leaks, and incomplete cleanup

| Reject | Required behavior |
|---|---|
| `let _ = state.lease()?;` to acquire the guard for a protected operation. | Handle a busy lease and keep the acquired guard in scope through the operation. |
| A fixed `sleep` as proof of readiness, busy waiting, or retrying every failure forever. | Wait for an observable event. Define a timeout or cancellation path and retry only recoverable failures. |
| Holding a blocking lock across `.await`, or waiting on a prompt while holding the lock needed by `disconnect`. | Limit the critical section and recheck state before committing a change. |
| Dropping a child or worker handle while still relying on its result, or letting a queue grow with unrestricted input. | Define who stops and reaps each child, observes worker failures, and bounds pending work. |
| Returning early before required cleanup, panicking in `Drop`, or abandoning IPv6 cleanup after an IPv4 failure. | Use scoped guards and attempt each independent recovery step. Return cleanup errors the caller needs to act on. |

The difference between `_` and `_lease` matters here. The wildcard drops
the temporary at the end of the statement. A named binding keeps the guard
alive. In `firewall::release`, the following code also rejects a busy lease.

```rust
let _lease = state
    .lease()?
    .context("A TUN session is running. Disconnect it first.")?;
```

### Breaking VPN protection or exposing secrets

- Never print credentials, raw API responses, engine logs, or profile
  contents to diagnose a failure. Do not put secrets in process arguments,
  environment variables, ordinary temporary files, or test snapshots.
- Never disable certificate verification, accept credentials for a different
  API origin, or bypass file ownership, permission, symlink, or socket peer
  checks to make a connection work.
- Never pass untrusted input through `sh -c`, interpolate it into firewall
  rules, or resolve privileged tools through the caller's `PATH`.
- Never open direct traffic as a fallback for a failed protected tunnel,
  flush the host ruleset, or remove another owner's rules. Preserve the
  [kill switch and recovery guarantees](#tunnels-dns-and-the-firewall).

### Bypassing checks or misleading reviewers

- Never add `#![allow(warnings)]`, `#![allow(clippy::all)]`, blanket
  `#[allow(dead_code)]`, or an underscore prefix to hide a real defect.
  Do not drop a target, feature, or lint from a check to get a passing run.
- Never delete a valid regression test, weaken an assertion, add `#[ignore]`
  to hide a failure, or change expected output just to match a bug. Never
  bypass the behavior under test with `cfg!(test)` or a special input.
- Reject tests that always pass, mocks that return the expected answer
  without checking the request, and tests that depend on execution order,
  shared temporary paths, or a lucky delay.
- Do not ship reachable `todo!()`, `unimplemented!()`, fake success stubs,
  stray `dbg!` or debug `println!` calls, commented-out implementations,
  or temporary workarounds with no remaining technical reason.
- Never add a production dependency solely for tests, enable unrelated crate
  features, or raise the minimum Rust version as a side effect of a refactor.
  Review manifest and lockfile changes together.
- Never claim a check passed without running it. Report skipped and blocked
  checks explicitly. A simulated connection cannot establish that a live
  VPN works.

## Patterns that need context

A Rust construct alone is rarely enough to reject a change. Check what it
does at that call site.

- `unwrap` and `expect` can make a test fail at the exact broken assumption.
  In production, an `expect` needs a demonstrable invariant, such as
  formatting an integer into a `String`. An assumption about the network
  or the host filesystem cannot provide that guarantee.
- `Arc::clone` can share a shutdown flag across threads. A small owned copy
  can preserve a snapshot for rollback. Explain who needs the data and why.
- A boolean can represent a single independent setting with an obvious
  meaning at the call site. An options struct for one flag is rarely useful.
- A targeted lint exception can document a platform or compiler constraint.
  A test that requires a real kernel feature can be opt-in when the
  prerequisite and the command to run it are documented.
- Function length, argument count, and optional Clippy findings prompt a
  review. Avoid mechanical rewrites that make the code harder to follow.

Before submitting a change, review the [testing guidance](#regression-tests),
run the [checks](#checks), and go through the [checklist](#review-checklist).

## Start with what the user sees

When someone runs `dexgram-vpn connect Paris`, they expect the client to
look up Paris in the catalog. The help text once promised city selection
while the parser treated every positional argument as a two-letter country
code. The build, tests, and Clippy all passed. We had missed the command
a user would actually type.

- **For a bug fix**, write the smallest test that reproduces the problem.
  Run it against the current code and confirm it fails for the expected
  reason. Apply the fix and rerun the same test.
- **For a refactor**, identify the behavior to preserve. Reuse existing
  coverage where possible. Fill any gap with a characterization test that
  passes both before and after the change.
- **For an intentional behavior change**, explain what will differ for
  users. Update tests, help text, and examples together.

Keep each commit focused. Separate unrelated fixes, formatting changes,
and dependency updates so reviewers can assess each on its own.

## Arguments and server selection

`crates/dexgram-cli/src/cli.rs` parses arguments. The core defines valid
filters and finds matching servers in `crates/dexgram-core/src/catalog.rs`.
The CLI chooses a profile in `crates/dexgram-cli/src/main.rs` and either
starts a connection or sends the selection to a running tunnel. Apply the
same validation rules on both paths.

| Command after `dexgram-vpn` | Expected behavior |
|---|---|
| `connect fr` | Select country `FR`. |
| `connect Paris` | Look up the city in the catalog. |
| `connect Silicon Valley` or `connect "Silicon Valley"` | Resolve both forms to the same city name. |
| `connect --city "Silicon Valley"` | Read the full name as one option value. |
| `connect --city LA` | Interpret `LA` as a city even though it has two letters. |
| `connect vpn.example.org` | Use that exact domain if listed. Never fall back to a different server. |
| `connect Paris --city Lyon` | Reject the duplicate city before opening a connection. |
| `list FR`, `servers FR` or `check FR` | Accept only a country code as the optional positional argument. |

Checking only for a period would misclassify `St. Louis` as a domain. Keep
cases like this in the tests so the parser can handle them without a growing
list of exceptions for individual cities or providers.

Validate everything you can locally before reading an account number,
starting a process, or editing a profile. The client can reject a malformed
domain on its own. It needs the catalog to tell whether a well-formed
domain is available.

## Rust style and readability

The project uses Rust edition 2024, requires Rust 1.88 or newer, and
forbids `unsafe` code. Check new APIs and dependencies with the minimum
version from [`Cargo.toml`](../Cargo.toml). When using rustup, run the
checks from the workspace root so [`rust-toolchain.toml`](../rust-toolchain.toml)
selects Rust 1.88.0 with rustfmt and Clippy. When raising the minimum,
update both files together. The release workflow checks that the compiler
matches the minimum declared by each crate.

### Coding conventions

Follow the surrounding module. Write identifiers, comments, Rustdoc, CLI
help, and diagnostics in English. Keep external protocol names and user
data in their original form.

| Item | Convention | Example |
|---|---|---|
| Modules and module files | `snake_case` | `firewall_cli` in `firewall_cli.rs` |
| Functions, methods, fields, and locals | `snake_case` with a specific meaning | `parse_origin`, `load_rate`, `server_count` |
| Structs, enums, variants, traits, and type aliases | `UpperCamelCase`, including acronyms | `DnsSettings`, `Mode::Socks` |
| Constants and statics | `SCREAMING_SNAKE_CASE` | `MAX_LOG_LINE` |
| Boolean queries | Use a positive predicate where possible | `is_empty()`, `is_default_origin()` |
| Conversions | `as_` for a borrowed view, `to_` for a conversion by reference, `into_` for a consuming conversion | `as_str()`, `to_ascii_uppercase()`, `into_servers()` |
| Test names | State the behavior and the relevant condition | `check_rejects_invalid_filters_before_preparing_the_engine` |
| CLI options | `kebab-case` in the CLI, `snake_case` in Rust | `--ipv4-only` and `ipv4_only` |

- Let `rustfmt` handle layout. Do not add `#[rustfmt::skip]` to preserve
  hand-aligned code. Keep imports specific and remove unused ones.
- A short name like `i` for a local index or `ip` for an address is fine.
  Avoid abbreviations that require a reader to search another file.
  Include units in numeric names when the type leaves them unclear.
- Write `if ready` and drop redundant `== true` comparisons. Use
  `is_empty()` to check for emptiness. Remove redundant branches and
  double negatives. Bind the result of an `if` or `match` directly when
  each branch would otherwise assign to the same mutable variable.
- Keep a clear loop when a chain of combinators obscures control flow.
  Avoid putting unrelated work into one expression to save lines.
- Apply these conventions to new and changed code. Keep existing public
  names and serialized keys compatible with callers.

### Functions and data types

- Use enums for mutually exclusive choices. A single `Mode` can hold
  `Mode::Tun`, `Mode::Socks(port)`, or `Mode::Check(port)`. This prevents
  a request from selecting both a TUN and a local proxy. A boolean works
  well for an independent option whose meaning is clear at the call site.
- Parse input into domain types at the boundary. A validated `Account`
  preserves leading zeros that an integer would lose. Use `Option` for
  expected absence. Reserve sentinel values for protocols that define them.
- Use Serde structs and enums for known formats. Reach for `serde_json::Value`
  when the shape genuinely varies or you need to preserve unknown fields.
- Keep fields and functions private where possible. Preserve public
  signatures and document errors, including any side effects that may
  already have occurred when a call fails.

When a function grows past about 50 lines or takes more than five parameters,
look for independent decisions. Extract a step if you can give it a clear
name and test it in isolation. Keep operations together when their order
protects a transaction.

Share code when the two callers would need it to change for the same reason.
Before introducing a trait, macro, generic type, or `utils` module, try a
private function in the module that owns the rule.

### Ownership, iteration, and conversions

- Borrow with `&str`, `&[T]`, or `&Path` for read-only access. Take ownership
  when you need to keep a value, send it to a thread, or control when a
  secret gets dropped.
- For each `clone()`, identify who needs each copy. When choosing a gateway,
  iterate over borrowed servers and copy only the selected candidates.
  A small local copy can be worth it if it keeps lifetimes easy to follow.
- Choose the clearest loop or iterator. Use `find` or `any` when the first
  match is enough. Avoid intermediate collections, sorting a whole list to
  find a minimum, and rebuilding strings on every iteration. Sorting for
  `list` makes sense because users see the order.
- Handle failures early with `?`, `let … else`, or an explicit return. Match
  variants exhaustively when a new variant should force you to revisit a
  decision. Watch for nested conditions and double negatives.
- Check bounds before indexing or narrowing an integer. Use `TryFrom` for
  fallible conversions. Distinguish bytes from characters, especially in
  accented city names. Build paths with `Path` and `join`.
- Name protocol and resource limits and explain why they exist. Reject an
  oversized input in full. The first 16 digits of a longer string could
  identify a different, valid account.

Measure before adding complexity to save time or memory. Calling
`words.join(" ")` once per invocation keeps the parser simple. Repeating
the same allocation for every server in a catalog warrants a closer look.

## Error handling

When choosing a profile automatically as root, distinguish a missing system
profile from an unreadable file or a dangling symlink. Only a missing profile
allows the client to fall back to the personal profile.
In `crates/dexgram-cli/src/main.rs`, we inspect the path without following
symlinks.

```rust
fn system_profile_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        // Even a dangling link is a configured profile. Let the private reader reject it.
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Cannot inspect the system profile."),
    }
}
```

Replacing this function with `path.exists()` would hide some access errors.
A dangling symlink must reach the private file reader so it can reject it.

- Propagate failures with `Result` and `?`. Add context where you know which
  operation failed. Preserve typed errors when callers need to decide what
  to do next. Converting an error to a `String` too early forces callers to
  parse text. Report the diagnostic once.
- Review `.ok()`, `let _ =`, `if let Ok`, `filter_map(Result::ok)`, and
  `unwrap_or_default()`. What information gets lost? Is it safe to continue?
  The catalog can skip a malformed record, but the caller needs to know
  when no usable server remains.
- Avoid `unwrap`, `expect`, `panic!`, and assertions on external input. If an
  internal invariant justifies `expect`, explain why failure is impossible.
  Formatting an integer into a `String` is one example in this project.
  Writing to a file can fail.
- If recovery also fails, preserve both causes. Tell the user what changed
  and how to recover. Never return success just because an error was logged.

## Protect the account and the host

A failed operation can leave a process running, a firewall rule in effect,
or a file on disk. For each change to the system, identify who owns the
resource, when the change becomes visible, and how to recover if the next
step fails.

### Accounts and profiles

- Keep account numbers, tokens, and passwords out of command-line arguments,
  logs, error messages, and captured test output. Use fake credentials in
  tests. A TOML parse error can include the offending line, secret and all.
- Limit the lifetime and number of copies of each secret. Reuse types that
  clear their contents on drop. Keep the engine configuration in memory.
  Preserve certificate verification and keep saved credentials bound to
  their API origin.
- Respect the privilege boundaries between a regular user, the original
  caller under `sudo`, and the system service. Keep the ownership,
  permission, and link checks in `crates/dexgram-cli/src/private.rs`.
  Verify the identity of the Unix socket peer before accepting a command.
- Protect profile reads and replacements against concurrent writes. If you
  detect an intervening edit, preserve it. Once a rename succeeds, the new
  profile is visible. If syncing the directory then fails, deleting the
  keyring entry referenced by the new profile would break that profile.

### Tunnels, DNS, and the firewall

- `login` and `list` must never register a device. When connecting, confirm
  that a server matches before requesting VPN credentials. Close the API
  session before starting TrustTunnel.
- Treat process startup, engine confirmation, the SOCKS5 traffic check,
  and DNS status as separate events. The engine can connect even if DNS
  setup fails. Local status alone cannot confirm the exit country.
- Honor an explicitly selected server. Fallback attempts in SOCKS5 and
  `check` mode must respect the filters and stay in the same country.
  TUN mode has its own recovery rules.
- Keep the intended traffic block in place if a protected TUN fails.
  Distinguish a deliberate disconnect from a crash or a service restart.
  Respect lockdown mode and leave other owners' firewall rules alone.
- Clean up both IPv4 and IPv6 even if the first attempt fails. Test traffic
  and DNS resolution in an isolated environment. A successful `nft`
  transaction alone cannot tell you which packets got through.

### Processes, threads, and cleanup

- Use ownership and scope to release files, locks, and signal registrations.
  If callers need to know about a cleanup failure, provide an explicit
  operation that returns a `Result`. Keep `Drop` as a fallback that cannot
  panic.
- Whenever you start a child process or thread, decide how to stop it,
  wait for it, and report failures. Test cleanup after partial startup
  and check what happens when cleanup runs twice.
- Hold locks only as long as the operation requires. Avoid waiting for
  network I/O or user input while holding a lock. Never hold a blocking
  lock across an `await`. Before adding `Arc<Mutex<T>>`, check whether one
  thread could own the data. Bound queues when producers can consistently
  outpace the consumer.
- The client uses blocking I/O. Identify the specific problem an async
  runtime would solve before adding one. Use a signal or channel to wait
  for an event. Avoid busy loops. Set timeouts and retry limits based on
  the protocol.

## Repository maintenance

- Explain invariants, ordering constraints, and Linux-specific behavior in
  comments. Remove comments that restate the code, old implementations
  left in comments, and transcripts of conversations with coding assistants.
  Check `--help` after editing doc comments that Clap uses.
- Before deleting apparently unused code, check public callers, both
  binaries, macros, supported platforms, and `cfg` conditions. Remove
  stray debug output, temporary files, and reachable `todo!()` or
  `unimplemented!()` calls.
- Before adding a dependency, check the standard library and the crates
  already in use. Enable only the features you need, keep test dependencies
  separate, and review `Cargo.lock`. Use established libraries for protocols
  and cryptography.
- Trace duplicate dependencies with `cargo tree -d` and `cargo tree -e features`.
  If `cargo machete` is installed, verify its findings manually before
  removing a dependency.
- Avoid global lint suppressions. Document the specific constraint behind
  any local exception. Never silence a warning just to get a clean build.

## Regression tests

For `check --server vpn.example.org:443`, checking that the command fails
would miss a regression. A missing engine would also cause the command to
fail. In `crates/dexgram-cli/tests/cli.rs`, we deliberately supply a
nonexistent engine path and assert **both the exit code and the domain
error**. This tells us that the client validates the domain before looking
for the engine.

- Test a rule in its module and its observable effects in an integration
  test when each catches a different failure. Check what must *not* happen
  too, such as a network request, device registration, or file change.
- Cover relevant boundaries, incomplete inputs, and partial failures.
  Derive expected results independently of the implementation under test.
  A fake server should verify the requests it receives.
- Isolate temporary directories, environment variables, ports, and sockets.
  Clean up even on failure. Wait for an observable event. Adding a `sleep`
  to stabilize a flaky test can hide a race.
- In tests, `unwrap` and `expect` are appropriate when a failure should end
  the scenario. Include enough context to identify the failing case.
- Never weaken an assertion, arbitrarily change an expected result, ignore
  a failing test, or add a test-only shortcut to production code.

## Checks

Run commands from the repository root. Test the core independently with
`cargo test --locked -p dexgram-core`. For changes to `connect`, try
`cargo test --locked -p dexgram-cli connect` before running the full suite.

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets --all-features
cargo test --locked --workspace
cargo test --locked --workspace --release
cargo test --locked --workspace --doc
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo build --locked --workspace --release
```

### Additional checks

For changes to the portable API, check the core and its tests against
the Windows and macOS targets you have installed.

```sh
cargo check --locked -p dexgram-core --all-targets --target x86_64-pc-windows-gnu
cargo check --locked -p dexgram-core --all-targets --target x86_64-pc-windows-msvc
cargo check --locked -p dexgram-core --all-targets --target aarch64-pc-windows-msvc
cargo check --locked -p dexgram-core --all-targets --target x86_64-apple-darwin
cargo check --locked -p dexgram-core --all-targets --target aarch64-apple-darwin
```

These checks cover compilation only. Test platform behavior on the
target system when a native client is available.

| When | What to run |
|---|---|
| TrustTunnel is available and local sockets are allowed | Run `cargo test --locked --workspace -- --include-ignored` with default features. See [engine setup](../README.md#try-the-cli-from-a-local-checkout). |
| You changed the firewall, routes, or DNS | Follow the [isolated network tests](firewall.md#verify-the-target-host). `--all-features` compiles the kernel test behind `netns-test`, but the test remains ignored by default. |
| You changed the system service | Check the profile and [systemd service](systemd.md) transitions on a test machine. |
| `cargo-llvm-cov` is installed | Run `cargo llvm-cov --workspace --summary-only`. Review untested branches, especially error paths. |

Use a disposable VM with console access for firewall experiments. A rule
change can cut off the only SSH connection you have to recover the host.

### Extended Clippy review

The strict Clippy check above should pass with no warnings. For a broader
review, use the following command to identify additional points worth
examining by hand.

```sh
cargo clippy --locked --workspace --all-targets -- \
  -W clippy::all -W clippy::pedantic -W clippy::nursery \
  -W clippy::unwrap_used -W clippy::expect_used -W clippy::panic \
  -W clippy::todo -W clippy::unimplemented -W clippy::dbg_macro \
  -W clippy::redundant_clone -W clippy::needless_collect \
  -W clippy::inefficient_to_string -W clippy::implicit_clone \
  -W clippy::large_types_passed_by_value -W clippy::unnecessary_wraps \
  -W clippy::needless_pass_by_value -W clippy::too_many_lines \
  -W clippy::cognitive_complexity -W clippy::await_holding_lock
```

Consider each suggestion in context. For example, taking an account by
value can let the client erase it as soon as authentication finishes.
Switching to a reference just to satisfy a lint could keep that secret
alive longer.

## Review checklist

- [ ] I checked the diff against the [forbidden practices](#forbidden-practices).
- [ ] Names and formatting follow the [coding conventions](#coding-conventions).
      I removed copied branches, accidental allocations, and temporary bypasses.
- [ ] A test reproduces the bug or covers the behavior to preserve.
- [ ] The client rejects invalid input before avoidable side effects.
- [ ] Partial failures, shutdown, and recovery leave the system in a known state.
- [ ] The diff contains no secrets, local artifacts, or unrelated changes.
- [ ] The API, existing profiles, help text, and examples remain consistent.
- [ ] I ran the relevant tests and reviewed the full diff.
- [ ] I reported which checks passed, failed, or were skipped, and distinguished
      local simulations from tests against a live VPN.
