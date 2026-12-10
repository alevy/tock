# Tock Pull Request Process

## Abstract

This document describes how pull requests to the main Tock repository are
reviewed and merged: what authors can expect, what reviewers are responsible
for, and how to tell when a pull request can be merged. These are the rules of
the Tock [core working group](./wg/core/README.md). They are also the rules
for any other [working group](./wg/README.md) that has not adopted its own in
its charter.

<!-- npm i -g markdown-toc; markdown-toc -i CodeReview.md -->

<!-- toc -->

- [Related Documents](#related-documents)
- [For Pull Request Authors](#for-pull-request-authors)
- [Who Can Merge a Pull Request](#who-can-merge-a-pull-request)
- [Review Levels](#review-levels)
  * [Choosing a Level](#choosing-a-level)
- [Obligations](#obligations)
- [Approvals](#approvals)
- [Last-Call](#last-call)
- [Merging](#merging)
- [Shepherds](#shepherds)
- [Pull Request States](#pull-request-states)
  * [Clocks](#clocks)
- [Closing Pull Requests](#closing-pull-requests)
- [Labels](#labels)
- [Comments and Review Criteria](#comments-and-review-criteria)
  * [General Review Principles](#general-review-principles)
  * [`unsafe` Code](#unsafe-code)
  * [Review Guide by Repository Subsystem](#review-guide-by-repository-subsystem)
    + [Core Kernel (`/kernel` crate) Not Including HILs](#core-kernel-kernel-crate-not-including-hils)
    + [HILs](#hils)
    + [Capsules](#capsules)
    + [Chips](#chips)
    + [Boards](#boards)
    + [Arch](#arch)
    + [Libraries](#libraries)
- [Other Tock Repositories](#other-tock-repositories)

<!-- tocstop -->

## Related Documents

- [Contributing](../.github/CONTRIBUTING.md): how to prepare and submit a
  pull request, including Tock's [AI policy](../.github/CONTRIBUTING.md#ai-policy).
- [Code Goals](CodeGoals.md) and [Style](Style.md): what Tock code should look
  like.
- [Unsafe Code in Tock](UnsafeCode.md): requirements for `unsafe` code and
  Safety comments.
- [Tock Continuous Integration](CI.md): how CI is organized and how to run it
  locally.

## For Pull Request Authors

Before asking for review, an author should:

- fill in the pull request template, including the AI use section;
- run `make prepush` locally; and
- make sure the pull request passes CI. Except for drafts, reviewers may wait
  for CI to pass before reviewing in depth.

In return, every pull request has a [shepherd](#shepherds) who is responsible
for moving it toward a decision. The shepherd is the author's point of
contact: ask them if it is unclear what the pull request is waiting on.

When a reviewer asks for changes, the pull request is marked
`waiting-on-author`. If the author does not respond, it is closed after the
period in [Clocks](#clocks). A closed pull request can always be reopened.

## Who Can Merge a Pull Request

Working groups have [purview](./wg/README.md) over parts of the repository,
listed in their charters and in `.github/labeler.yml`. A pull request can be
merged when either of these holds, whichever happens first:

1. it meets the merge rules of every working group whose purview it touches;
   or
2. it meets the core working group's rules in this document.

Changes outside every working group's purview follow the core working group's
rules. When the core working group merges a pull request within another
working group's purview, it should still request that group's review.

## Review Levels

Every pull request has one review level. The level sets how many approvals
are needed and whether there is a waiting period. A pull request without a
level label is treated as **moderate**.

| Level | Typical changes | Requirements |
|---|---|---|
| `trivial` | No change in behavior: typos in comments or documentation, formatting, lint-only fixes, reformatted Safety comments, working group notes, editorial TRD fixes, mechanical changes whose equivalence is verified (for example, a compiler-checked rename). | 1 approval. |
| `minor` | Small changes that are easy to reason about and have limited reach: an obvious bug fix in non-critical code, tests, components, board changes that are compiler-checked refactors, tool or version bumps, small documentation updates, small CI test fixes, kernel changes that touch no invariant and add no export. | 1 approval from someone other than the author. |
| `moderate` | A new capsule; a chip peripheral driver or HIL implementation; a new board; behavior changes to Tier 1 boards; a `SyscallDriver` interface change; new CI jobs or harnesses; changes with a RAM or flash cost across many boards; changes that need platform or subsystem expertise to review. | 2 approvals. An author who is a core working group member (or a member of the working group whose purview the change is in) counts as one. |
| `major` | Changes to a kernel invariant, or a new kernel export or capability; new or changed HIL traits; process loading, context switching, memory protection, or the scheduler; a new subsystem; cross-cutting refactors that are not verifiably mechanical; draft TRDs. | 2 approvals from people other than the author, including one from someone with expertise in the affected area, and a [last-call](#last-call). |
| `consensus` | Adopting or changing the normative content of a TRD; the system call ABI; project policy documents (including this one, `CONTRIBUTING.md`, `ExternalDependencies.md`, and working group charters); new external dependencies; removing features or subsystems; project-wide direction. | Agreement of the core working group: a last-call of at least one week that includes a core working group call, or approval from every core working group member, whichever happens first. |

### Choosing a Level

- The level is set by the most critical code whose guarantees the change can
  affect, not by the size of the change or the files it touches. A one-line
  change to a chip's alarm driver can affect the correctness of the kernel's
  virtual alarm.
- Only the pull request's own commits count. If it is stacked on another pull
  request, label it as if the other were already merged.
- Pull requests into a feature branch follow the rules agreed for that branch.
- Any core working group member can raise a pull request's level. Lowering a
  level needs the agreement of whoever raised it.
- A pull request merged with one approval must carry the `minor` or `trivial`
  label, applied by the approver.

## Obligations

Obligations are additional requirements that apply regardless of level. A new
chip may be `moderate` and still carry `unsafe:local`.

- `unsafe:local`: the change adds, modifies, or removes `unsafe` code whose
  soundness argument is self-contained and affects only users of that chip,
  board, or module (for example, MMIO register setup or board startup), or
  changes only Safety comments. One of the approvals must check the `unsafe`
  code and its Safety comments against [Unsafe Code in Tock](UnsafeCode.md).
- `unsafe:contract`: the change defines or changes a `# Safety` contract, adds
  or changes `unsafe` code in kernel, arch, or shared code that other code
  relies on for soundness, or changes something existing `unsafe` code relies
  on. One of the approvals must be a soundness review: the approver reviews
  the change for soundness specifically and says so in the approval.

## Approvals

- An approval is a GitHub "Approve" review from a core working group member,
  or from a member of a working group on a pull request within that group's
  purview.
- "Request changes" blocks merging until the reviewer who requested changes
  approves or dismisses their review, or the core working group decides to
  override it. Use "Comment" for feedback that should not block merging.
- New commits or a rebase dismiss earlier approvals, and the pull request
  needs to be approved again. To re-approve quickly after a rebase, compare
  the approved and rebased commits with `git range-diff`.
- An approval from someone who wrote more than minor parts of the pull
  request does not count toward the required approvals.

## Last-Call

The `last-call` label means: "this pull request will be merged at a stated
time unless someone objects." The period starts when the label is applied,
and whoever applies it should comment with the time it ends.

- `major` pull requests need a last-call of at least one business day after
  the required approvals.
- `consensus` pull requests need a last-call of at least one week that
  includes a core working group call, unless every core working group member
  has approved.

An objection during last-call ends it. A new last-call starts once the
objection is resolved.

## Merging

A pull request can be merged when it meets the requirements of its level and
obligations, has no outstanding "Request changes" review, and passes CI. Any
approver may then merge it, using the merge queue. The shepherd makes sure
someone does.

## Shepherds

Every open pull request has a shepherd. The shepherd is responsible for the
pull request reaching a decision, not for reviewing it, although they may also
review it.

- A core working group member shepherds their own pull requests.
- Other pull requests are assigned a shepherd, currently at random by Tockbot
  from a pool of members who have opted in. Members of a working group may
  shepherd pull requests within their group's purview.
- Shepherds may hand off a pull request by asking another person to take it
  and reassigning it once they agree. A shepherd who will be away longer than
  the first-response clock should hand off their pull requests.

The shepherd:

1. responds within the first-response clock, even if only to say what happens
   next;
2. sets the level and obligations when they differ from the default;
3. finds the required reviewers, including working groups whose purview the
   change touches and any needed expertise;
4. keeps the pull request moving when a clock runs out: asking specific
   reviewers, reviewing it themselves, or marking it `paused` or `blocked`;
5. starts last-call when needed;
6. makes sure the pull request is merged once it meets the requirements, or
   closes it.

## Pull Request States

- `waiting-on-author`: the next step belongs to the author.
- `blocked`: the pull request cannot be merged until something else happens,
  such as another pull request, an upstream change, or a release. The
  shepherd notes what it is blocked on.
- `paused`: progress has stopped for a known reason and is expected to resume,
  for example because a needed reviewer or the author is away. The shepherd
  notes the reason and when work is expected to resume.

### Clocks

These periods are starting points and will be adjusted as the core working
group gains experience with them.

| Situation | Period | Then |
|---|---|---|
| No response to a new pull request | 1 week | The shepherd responds. |
| Waiting on reviewers | 2 weeks | The shepherd asks specific reviewers, reviews it, or marks it `paused`. |
| `waiting-on-author` | 4 weeks | The shepherd reminds the author that it will be closed. |
| `waiting-on-author` | 6 weeks | The shepherd closes it. |
| `paused` or `blocked` | Clock stops | The shepherd checks on it monthly. |

Pull requests past a clock are reviewed briefly on the core working group call
once a month.

## Closing Pull Requests

- The shepherd may close a pull request that has passed the
  `waiting-on-author` clock.
- Rejecting a pull request on its merits needs the agreement of a second core
  working group member and a written explanation.
- The shepherd may close a pull request without a second opinion when it:
  - does not follow the [AI policy](../.github/CONTRIBUTING.md#ai-policy);
  - comes from an author who cannot explain or defend the change when asked;
  - ignores a required part of this process, such as combining many unrelated
    changes or leaving the pull request template empty for a non-trivial
    change; or
  - is made in bad faith or violates the code of conduct.

  The closing comment says which of these applies and what would fix it.

A closed pull request can be reopened once the reason for closing it is
addressed.

## Labels

- Review levels: `trivial`, `minor`, `moderate`, `major`, `consensus`.
- Obligations: `unsafe:local`, `unsafe:contract`.
- States: `waiting-on-author`, `blocked`, `paused`, `last-call`.
- Areas and working groups: applied automatically from `.github/labeler.yml`.

Labels that are no longer used will be removed, and duplicate area labels will
be merged.

## Comments and Review Criteria

Most pull requests will receive comments and reviews via GitHub from core team
members and other interested parties. Likely, only trivial pull requests (e.g.
spelling/formatting fixes, test fixes, or documentation/comment updates) will be
merged without discussion.

The types and detail of the comments will vary based on the type of change and
the location within the repository of the changes. Changes at the `major` or
`consensus` level will receive a more thorough review. Similarly, changes to code that is used
widely (e.g. changes within the core `kernel` crate) will be more scrutinized.

To help pull request reviewers and pull request submitters alike, we document
review principles that will be used when evaluating pull requests.

### General Review Principles

**PR Mechanics**

- Is this a self-contained change, or should portions of the pull request be
  split into separate PRs? Note, this is not evaluated by number of files or
  changed lines, but rather by the semantic meaning of the changes.
- Are the commits all relevant to the change, or are there possibly unrelated
  branches that are unintentionally included?
- Does the PR provide enough explanation to help reviewers understand its
  purpose, and to explain the change for future readers of the code? Does the PR
  link to relevant tracking issues or other discussions? Are there existing
  discussions that should be referenced?

**Documentation and Comments**

- Many core designs of Tock are documented in specific markdown files. Does this
  PR change any of those designs/details, and are the corresponding documents
  updated?
- Does the change include proper rustdoc comments for new files and new data
  structures?
- If the change is user-facing (i.e. part of a public API or command line
  interface) does it include enough helpful information for users to understand
  how to use it?
- If documentation is removed, is it clear that it is no longer accurate or
  needed? Or is there justification for removing the documentation?

**Code**

- Is `unsafe` used? If so, the changes in this PR need to be carefully
  evaluated. The purpose of `unsafe` must be documented and why it is used
  correctly must be explained in a comment.
- Is `unsafe` used when code is not actually memory or type unsafe (i.e. does
  not violate the Rust safety model)? This should not be marked `unsafe` and
  instead should likely be marked safe or use a capability.
- Does the code use interrupts and callbacks? If so, the code MUST NOT issue a
  callback from a downcall. The callback may ONLY be called in response to an
  interrupt. Using deferred calls is often necessary to remedy this.
- Are Rust features (i.e. conditional compilation and `#[cfg]`) used? These must
  be clearly motivated and documented, and are only permitted in specific cases.
- Are `lib.rs` or `mod.rs` files added? In general these should only be used to
  reference other modules and setup exports. Actual OS logic should be in
  descriptively named files.
- `static_init!()` (and similar) must only be called from board crates.
- Is any new functionality both publicly exported and have invariants which
  cannot be enforced by the type system or other automated means (e.g., they
  provide access to sensitive core kernel data structures)? If so, this should
  likely be guarded with a capability.
- Uses of `#inline` directives should explain in an adjacent comment why they
  are needed.

### `unsafe` Code

All `unsafe` usage MUST be accompanied by Safety comments. See
[Unsafe Code in Tock](UnsafeCode.md) for the required format of Safety
comments.

### Review Guide by Repository Subsystem

In addition to general code review practices, certain review principles are only
applicable in specific portions of the tock kernel repository.

#### Core Kernel (`/kernel` crate) Not Including HILs

In general, any substantial changes to the kernel crate should be accompanied
first by a discussion issue. This permits discussion on if the change should be
included in the Tock kernel and if so how it should be implemented.

All substantial changes should be clearly documented. New files should use `//!`
comments to explain their purpose, and all functions and data structures should
be clearly documented with `///` comments. Often additional documentation in
discrete markdown files is required as well.

Additionally, particularly subtle or extensively discussed rationale should be
included in the source file directly (often with a `//` comment). This leaves a
clear trace of how key design decisions in Tock were decided and why certain
aspects may not use the most intuitive design. This helps avoid re-hashing
discussions and assist new users with understanding the kernel.

All new exports from the core kernel crate must be carefully examined. Certain
functionality is only safe within the core kernel. As essentially every crate in
Tock uses `kernel` as a dependency, anything exported can be used broadly.
Functionality which is sensitive but _must_ be exported must be guarded by a
capability.

#### HILs

New HILs should follow the [TRD on HIL design](./reference/trd3-hil-design.md).

HILs should be well documented and not specifically matched to a single hardware
platform.

All valid errors should be enumerated.

HIL naming should be reasonably consistent and clear.

#### Capsules

Capsules should explain what they do in comments but do not need to be
rigorously commented.

**Virtualizers**

Virtualizers multiplex an underlying resource for multiple users.

- The `Mux` struct should handle all interrupts, and route callbacks to specific
  virtualizer users.
- The virtualizer should provide the same interface (i.e. HIL) as it uses from
  the underlying shared resource.

**Syscall Drivers**

Syscall drivers implement `SyscallDriver` to provide interfaces for userspace.

- These drivers must support potential calls from multiple processes. They do
  not need to be fully virtualized, e.g. a driver which rejects syscalls from
  all but the first process to access it is acceptable, but drivers must not
  break if multiple processes attempt access.
- They must return `CommandReturn::SUCCESS` for `command_id==0`.
- They should use the first argument to any upcalls as a ReturnCode.
- They should only provide an interface to userspace on top of some resource,
  and should not implement additional functionality which may also be useful
  within the kernel. The additional functionality should be a separate capsule.

#### Chips

Often changes within chip crates are difficult to test as not many reviewers may
have the specific hardware. Review comments often rely on visual inspection of
the code.

Files in a chip crate should avoid giving the impression of functionality which
is not actually implemented. This means avoiding peripheral files which only
contain registers or return `ErrorCode::NOSUPPORT` for all methods. A peripheral
must implement at least basic functionality to be merged in mainline Tock.

Chip crates should be properly named. Many chips use nested crates to represent
families of chips and to share implementations.

Rust `cfg` features should be avoided. However, in circumstances where different
chips differ in very small ways, and those differences are well understand and
likely documented in a datashet, chip-variant configs may be used. They should
be contained to a single file (i.e. not scattered throughout the crate). It
should be entirely unambiguous whether a feature is set or not (i.e. it should
be based on physical hardware where it is obvious which chip a user has).
Generally, this means `cfg` directives should be an explicit list of chips or'd
together. Rarely, if ever, is a `cfg(not ...)` the correct approach for anything
outside of unit tests.

#### Boards

Changes to boards are generally left to the maintainer or original contributor
of the board. Generally boards are thought of as examples or starting points,
and may vary in terms of what functionality is exposed.

New boards should explain how someone can get the hardware and how to get
started running Tock and applications.

#### Arch

Changes to the architecture crate are somewhat uncommon.

Any assembly should be clearly documented and explained why it is needed to be
in assembly.

#### Libraries

The libraries folder in the tock repo contains which is used by the Tock kernel
but is also logically distinct from the kernel and could be used outside of
Tock.

If code is added to libraries from other sources it should be clearly
attributed.

Changes to libraries may affect other (i.e. non-Tock) projects. Certain changes
may require discussions on how to include them without breaking downstream
users.

## Other Tock Repositories

This document covers the main Tock repository
([tock/tock](https://github.com/tock/tock)). Other repositories under
[tock/](https://github.com/tock) are maintained by the core working group
unless noted below. Their maintainers decide how pull requests are reviewed,
and the core working group may make final decisions when needed.

- [tock/libtock-c](https://github.com/tock/libtock-c): the C/C++ userspace
  runtime, maintained by the core working group.
- [tock/libtock-rs](https://github.com/tock/libtock-rs): the Rust userspace
  runtime, primarily maintained by @jrvanwhy.
- [tock/tockloader](https://github.com/tock/tockloader): the tool for loading
  the kernel and applications onto boards, primarily maintained by @bradjc.
