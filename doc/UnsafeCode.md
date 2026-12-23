Unsafe Code in Tock
===================

This document describes the requirements for `unsafe` code in Tock.

<!-- npm i -g markdown-toc; markdown-toc -i UnsafeCode.md -->

<!-- toc -->

- [Safety Contracts](#safety-contracts)
- [Safety Comments](#safety-comments)
  * [Declaration of `unsafe` Functions, Associated Functions, and Methods](#declaration-of-unsafe-functions-associated-functions-and-methods)
  * [Declaration of `unsafe` Traits](#declaration-of-unsafe-traits)
  * [Implementation of `unsafe` Traits](#implementation-of-unsafe-traits)
  * [Implementation of `unsafe` Trait Methods](#implementation-of-unsafe-trait-methods)
  * [`unsafe` Code Blocks](#unsafe-code-blocks)

<!-- tocstop -->

## Safety Contracts

Safety comments are more than explanations for human readers: together, they
form the argument that Tock is sound. The goal is that composing every Safety
contract in the codebase, together with the guarantees the compiler already
checks for safe Rust, is enough to argue (informally) that a program built from
these pieces has no undefined behavior, assuming each piece upholds the
obligations stated where it uses `unsafe`.

Obligations arise only where code uses `unsafe`: an `unsafe` block, an
`unsafe fn` declaration, an `unsafe trait` declaration, or an `unsafe impl`.
These are exactly the places that require Safety comments.

An obligation is _discharged_ by the Safety comment that argues why it holds at
that point, either from facts the code can establish directly or by citing a
guarantee of another contract. Code may instead pass an obligation on to its
own caller, by declaring an `unsafe fn` with the same requirement. This does
not discharge the obligation: a soundness argument is complete only once every
obligation is eventually discharged.

Two rules follow from this:

1. **Every property relied on for soundness MUST come from a contract or from
   specific code.** If the soundness argument for `unsafe` code depends on a
   property, that property must either be stated as a guarantee of something
   the code uses (e.g., a numbered guarantee of an `unsafe` trait), be stated
   as a requirement on the code's own caller, or follow from the behavior of
   specific safe code the argument relies on (see below). A property that
   implementations of a trait happen to have, but that the trait's contract
   does not require, cannot be relied on.

2. **Every obligation MUST be dischargeable where it is placed.** An obligation
   is only meaningful if the code responsible for it (the caller of an
   `unsafe fn`, the author of an `unsafe impl`, or the author of an `unsafe`
   block) can actually establish it, using only the guarantees available to
   it. In particular, safe code cannot carry obligations, so a safe function
   cannot make its callers responsible for soundness.

The argument in a Safety comment may rely on the behavior of specific safe
code: computations in the same function, invariants maintained by the same
module, or particular functions elsewhere, such as `<[T]>::len`. Such code
carries no obligations of its own, but it becomes part of the soundness
argument, and changing it can make the `unsafe` code unsound.

The argument MUST NOT rely on the behavior of safe code chosen by someone else:
callers of a safe function, implementations of a trait supplied through a
generic parameter or trait object, or callbacks. If soundness requires such
code to behave correctly, the requirement must be expressed through an
`unsafe fn` or an `unsafe trait` (for example, `core::iter::TrustedLen` rather
than `ExactSizeIterator`).

The second rule is a design constraint on `unsafe` traits and functions: the
guarantees they provide must be sufficient for their intended users to
discharge their own obligations. When designing one, write out the Safety
comment of a representative user's `unsafe` block. Every claim in that comment
should be justified either by a guarantee of a contract the user relies on or
by the behavior of specific safe code the user relies on.

For example, a driver that starts a DMA transfer with a volatile MMIO write must
argue that its prior writes to the buffer are not reordered past that MMIO
write. A volatile write orders only other volatile accesses, so the driver
cannot establish this on its own. The guarantee must therefore come from the
contract of something else the driver uses, such as a DMA fence.

## Safety Comments

All `unsafe` usage MUST be accompanied by Safety comments. These comments
discuss exactly why the `unsafe` code is necessary and what checks are needed
and completed to ensure the use of `unsafe` does not trigger undefined
behavior.

The core of these comments are invariants which `unsafe` code expects to be
upheld.

- Invariants should be succinct and specific.
- Invariants should be minimal in scope.

There are several fundamental types of `unsafe` code, each with their own
template for Safety comments:

### Declaration of `unsafe` Functions, Associated Functions, and Methods

On function and method declarations, the primary purpose of the `unsafe`
keyword is to indicate that there are invariants the **caller** of the
function is obligated to uphold.

- The Safety comment for a function MUST express all of the invariants a
  caller is assumed to uphold.

`unsafe fn`s must use the following template for a Safety comment:

    /// High-level summary of function behavior.
    ///
    /// [optional]: Additional non-safety documentation.
    ///
    /// # Safety
    ///
    /// Caller requirements for the use of this function to be safe.

Here is an example of a Safety comment for a method declaration:

    /// Set the return value the process will see after a syscall.
    ///
    /// This should only be called after a process has called a syscall.
    ///
    /// The process to set the return value for is specified by the `state`
    /// value. The `return_value` is the value that should be passed to the
    /// process so that when it resumes executing it knows the return value of
    /// the syscall it called.
    ///
    /// # Safety
    ///
    /// [`accessible_memory_start`, `app_brk`) define a range of valid,
    /// readable, and writeable memory that belongs to this process. This
    /// function has exclusive access to this memory range during operation.
    ///
    /// - `accessible_memory_start` must be a valid pointer to process memory.
    /// - `app_brk - 1` must be a valid pointer to process memory.
    /// - `app_brk` > `accessible_memory_start`.
    /// - `accessible_memory_start` is aligned to the native word type.
    /// - No Rust references exist to [`accessible_memory_start`, `app_brk`).
    unsafe fn set_syscall_return_value(
        &self,
        accessible_memory_start: *const u8,
        app_brk: *const u8,
        state: &mut Self::StoredState,
        return_value: SyscallReturn,
    ) -> Result<(), ()>;

### Declaration of `unsafe` Traits

On a trait declaration, the `unsafe` keyword indicates that there are
invariants that **implementations** of the trait are obligated to uphold, and
that other code (usually `unsafe` code) relies on for soundness.

- The Safety comment for a trait MUST express all of the invariants an
  implementation is required to uphold.
- These invariants SHOULD be a numbered list, each item with a short bold name,
  so that implementations and users can refer to them precisely (e.g.,
  "guarantee 1 (**Release**)"). Text in the Safety section outside of this
  list is explanatory and does not impose requirements.
- A guarantee may depend on conditions that the trait's users must establish.
  Such conditions MUST be stated as part of the guarantee ("If ..., then ..."),
  rather than as separate requirements, because they are not obligations on
  the implementation. Users that rely on the guarantee for soundness are
  responsible for establishing its conditions in their own `unsafe` code, as
  calling a safe trait method cannot itself carry obligations.
- Methods of the trait that are safe to call SHOULD NOT have a `# Safety`
  section. If a method's documentation describes what implementations must do,
  it should do so in an `# Implementation Requirements` section that refers to
  the trait's numbered guarantees rather than restating them.

`unsafe trait`s must use the following template for a Safety comment:

    /// High-level summary of trait behavior.
    ///
    /// [optional]: Additional non-safety documentation, including how users
    /// are expected to use the trait.
    ///
    /// # Safety
    ///
    /// [optional]: Why the trait is `unsafe`, i.e., what code relies on it for
    /// soundness.
    ///
    /// Implementations must guarantee the following:
    ///
    /// 1. **Name:** An unconditional guarantee.
    ///
    /// 2. **Name:** If <condition established by the user>, then <guarantee>.
    pub unsafe trait Example {
        /// High-level summary of method behavior.
        ///
        /// # Implementation Requirements
        ///
        /// Implementations must uphold guarantee 1 (**Name**) of the trait's
        /// `# Safety` section. [optional]: What this means in practice.
        fn method(&self);
    }

### Implementation of `unsafe` Traits

Each `unsafe impl` MUST be preceded by a `// SAFETY:` comment explaining how the
implementation upholds each of the trait's guarantees, referring to them by
number and name:

    // SAFETY:
    // - Guarantee 1 (**Name**): How this implementation upholds it.
    // - Guarantee 2 (**Name**): How this implementation upholds it.
    unsafe impl Example for MyType {
        // ...
    }

### Implementation of `unsafe` Trait Methods

For a trait method being implemented, you should **not** include a Safety
comment, as the canonical reference is in the trait definition. Comments with
additional information regarding how this specific implementation adheres to
the callee requirements should generally be included in the implementation
body. Method `impl`s MUST NOT introduce any new caller Safety requirements.

### `unsafe` Code Blocks

Rust requires that whenever an implementation performs an `unsafe` operation
it be encapsulated in an `unsafe` code block. Generally, `unsafe` code blocks
should be minimal and restricted to one operation.

We do not enforce strictly one operation per block (i.e.,
[clippy's multiple_unsafe_ops_per_block][clippy-mult-unsafe]) and permit
grouping of operations where the _reasoning_ around all of the grouped
`unsafe` operations are the same. When multiple operations are grouped in one
block, the Safety comment must explain how each operation's invariants are
upheld.

Each `unsafe` code block must have its own Safety comment that adheres to the
following template:

    // [optional]: Any generic code comments unrelated to Safety concerns.
    //
    // SAFETY: Explanation of how all required safety requirements are met.

The following is an example of a common-case Safety comment:

    // Get a reference to the slice of `GrantPointerEntry`s.
    //
    // SAFETY: This is safe, as `grant_pointers_memory_location` is aligned to a
    // `GrantPointerEntry`, and we ensured there is space for
    // `grant_ptrs_num` of `GrantPointerEntry`s allocated.
    let grant_pointers_uninit: &mut [MaybeUninit<GrantPointerEntry>] =
        unsafe { slice::from_raw_parts_mut(grant_pointers_memory_location, grant_ptrs_num) };

The following is an example of a grouped Safety comment. The multiple
requirements are listed.

    // SAFETY: These pointer reads require offsetting the pointer and then
    // using it to access memory. These both require the pointers to remain
    // valid, point to allocated memory, and be aligned.
    // - The memory is valid and allocated because we ensured there is room
    //   for the stack frame at the stack pointer and that it is within
    //   process memory.
    // - We verified the `new_stack_pointer` is properly aligned, and the
    //   offset pointers will be aligned as well.
    let (r0, r1, r2, r3, yield_pc, psr) = unsafe {
        (
            ptr::read(new_stack_pointer.add(0)),
            ptr::read(new_stack_pointer.add(1)),
            ptr::read(new_stack_pointer.add(2)),
            ptr::read(new_stack_pointer.add(3)),
            ptr::read(new_stack_pointer.add(6)),
            ptr::read(new_stack_pointer.add(7)),
        )
    };

[clippy-mult-unsafe]: https://rust-lang.github.io/rust-clippy/master/index.html#multiple_unsafe_ops_per_block
