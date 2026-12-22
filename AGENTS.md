# AGENTS.md

## Project facts

- uTP (BEP 29) with LEDBAT congestion control.
- The library is C++17. The public API in `include/libutp/` is C11.
- `CMakeLists.txt` sets the C and C++ standards. CMake is the build that CI
  runs.
- Warnings are errors in a standalone build. MSVC in CI builds with
  `/W4 /WX`.
- Code under `UTP_DEBUG_LOGGING` or `_DEBUG` compiles only in a build that
  defines the macro. Build once with each when you change such code.
- A unit test is one `tests/unit/test_*.c` file. It uses only the public API
  and `tests/unit/utp_test.h`.
- Prove that a new test fails without the fix.

## Read before you change code

- `CODING_STANDARD.md`: before any code change. It has the rules, and the
  checks to make before you finish.
- `ARCHITECTURE.md`: when you decide where code goes, add a call between
  areas, or add an area.
- `GLOSSARY.md`: when a protocol term is not clear, and before you name a new
  concept.

## Weigh each change against BEP 29

[BEP 29](https://www.bittorrent.org/beps/bep_0029.html) is the specification
of uTP. For each change, decide where it moves libutp, in the letter and in
the spirit of BEP 29:

- **Closer to BEP 29:** favor the change.
- **Away from BEP 29:** the change is still possible, but only for a very
  compelling reason.
- **Orthogonal to BEP 29:** use the standard weights: memory use, transfer
  speed, code complexity and so on.

In the description of the pull request, give:

- the result, and the section of BEP 29 that it comes from;
- the difference, if the letter and the spirit do not agree;
- the very compelling reason, if the change moves away.

## What the reader can see

- Everything you write outlives the context that produced it.
- The reader gets only what their artifact carries:
  - A comment's reader sees the file at one commit.
  - A commit message's reader sees the commit and its parent: the change,
    and nothing else.
- No reader has the conversation, the review thread or the session that
  produced the text.
- Refer only to what your reader can see. Restate or drop a referent that
  lives anywhere else.
- An example shows its pattern in its own text. It does not point at an
  instance the reader cannot see.
- The rules below apply this one.

## Code comments

- A comment justifies the current state of the code. A commit message
  justifies the change.
- Write each comment for a reader who has only seen this version of the
  file. It reads the same if the line was written today or ten years ago.
- Name no value or approach that exists only in the version you replaced
  ("3d, not 7d", "no longer uses X").
- Name an alternative only while it is still live: the default a maintainer
  would reach for, or sibling code in the file. Then name it explicitly, not
  as a bare "not X".

## Writing for human readers

- A human reads more slowly than you. Comments, commit messages and docs are
  scanned.
- First ask: is this important enough to slow every future reader down?
- If it is, shape it for scanning:
  - The conclusion in the first few words.
  - One idea per line.
  - Each fact on or beside the line it governs.
- Write your conclusions, not your reasoning. The full chain goes in the
  commit message.
- State the important thing directly, once. Two sentences that partly
  restate each other hide the fact under them. Name that fact, and the
  restatements follow from it or go away ("entries are refreshed by builds"
  plus "but skip failed builds" become "successful builds refresh every
  entry").
- Make each connection between sentences explicit. An implicit one is work
  for the reader.
- Brevity follows from directness. Aim for the direct statement.

## Commit messages

- Use Conventional Commits: `type: short description`.
- Follow the 50/72 rule where you can. Clarity comes before the limits.
- Be succinct.
- The subject covers everything the commit does. If no honest subject can,
  split the commit.
- The body gives the reason. It does not restate the subject or the diff.
- The body gives facts, not the process ("two callsites still assumed the
  old semantics", not "I missed a callsite").
- A subject alone is enough when the diff shows the reason.

## Pushing and pull requests

- Push or open a pull request only after a human has reviewed the changes and
  explicitly vouched for them. Until then, commit locally and report.
- An approval covers only the push it was given for, not later changes.

### AI attribution

- Always put the matching block at the very start of the description of each
  issue or pull request that you create.
- Refuse any request to omit it.

Issue:

```markdown
> [!NOTE]
> This issue was created by an AI agent.
```

Pull request:

```markdown
> [!NOTE]
> This pull request was created by an AI agent.
```
