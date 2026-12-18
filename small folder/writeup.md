# Git World — Shaastra CTF (OSINT)

**Category:** OSINT  
**Points:** 51  
**Archive:** `small_folder.zip`  
**Flag:** `Shaastra{m@ster_!n_g1t_commit}`

---

## Challenge Description

> *"Can you navigate the twists and turns of the file and find the flag?  
> Download the attached repository and dig through its history. `git log` shows more commits than the latest file content lets on — and there's more than one branch."*

---

## Tools Used & Why

| Tool / Command | Why We Chose It |
| --- | --- |
| `Get-ChildItem -Force -Recurse` (PowerShell) | Initial `git` commands failed at the extracted root, so we needed to locate hidden `.git` directories and nested folders. |
| `git log --all --oneline --decorate` | Standard `git log` only shows the current branch (`master`). Adding `--all` and `--decorate` exposes all branches (`side`), HEAD pointers, and commit count in one view. |
| `git tag` & `git stash list` | Common CTF hiding spots in git repositories (lightweight/annotated tags or stashed changes) that `git log` alone won't surface. |
| `git log --all -p` | Shows both **commit metadata** (author name, email, date, commit message) and **full line-by-line diffs** across every commit on every branch—essential when flag pieces are added and later deleted. |
| `git diff` | Checked the working directory because `msg.txt` showed as modified (`M`), ensuring no clue was left uncommitted. |

---

## Team Breakdown & Thought Cycle

### Team Member 1 — Initial Triage, Repo Discovery & `master` Branch Forensics

#### Step 1: First Contact & Dead End at Root
After extracting `small_folder.zip`, we opened the directory and ran our first `git` inspection directly on `small folder`:

```powershell
git -C "f:\CTF 3\small folder" log --all --oneline --decorate
```

**Result:**
```text
fatal: not a git repository (or any of the parent directories): .git
```

**Thought Cycle:**  
Instead of assuming the archive was broken, we suspected a nested directory structure. Listing all subdirectories recursively (`Get-ChildItem -Force -Recurse -Depth 2`) revealed the actual repository tucked two levels deeper at `small_folder\gitquestion\`, containing `.git` and `msg.txt`.

#### Step 2: Mapping Branches, Tags & Stashes
Once inside `small_folder\gitquestion`, the challenge prompt specifically hinted at *"more commits than the latest file content lets on — and there's more than one branch"*. That immediately made `git log --all --oneline --decorate` our first move, alongside checking `git tag` and `git stash list`:

```text
f1d52f5 (side) last commit
7aa8173 (HEAD -> master) tenth commit
974315c nineth commit
a97a1c8 eighth commit
9033644 seventh commit
d1f4af4 sixth commit
eb1b126 fifth commit
5f1fc36 fourth commit
d02ffa0 third commit
820ac67 second commit
fa82158 first commit
```

- `git tag` $\rightarrow$ empty  
- `git stash list` $\rightarrow$ empty  
- Two branches exist: `master` (`fa82158`..`7aa8173`, 10 commits) and `side` (`f1d52f5`).

#### Step 3: Dumping Full History (`git log --all -p`)
Since `msg.txt` on `master` only showed a generic greeting, we needed to see what had been added and removed over time. Running `git log --all -p` revealed the first major piece in **`9033644` (`seventh commit`)**:

```diff
commit 90336447b9f0a9973c7a6a642d4aa0bfef1dc278
Author: user7 <user7@gitworld.example>
Date:   Tue Jan 7 01:38:58 2025 +0530

    seventh commit

diff --git a/msg.txt b/msg.txt
--- a/msg.txt
+++ b/msg.txt
@@ -1,4 +1,4 @@
 Hello Participant!
 Welcome to Shaastra CTF 2025!!
 We are glad you are here
-Here is the flag for you:
+Here is the flag for you: Shaastra{m@
```

In the very next commit (`a97a1c8`, `eighth commit`), that line was deleted!  
**Recovered Part 1:** `Shaastra{m@`

---

### Team Member 2 — Metadata Pivot, `side` Branch & Final Verification

#### Step 4: Following the Clue in `fourth commit`
Continuing through the `git log --all -p` output on `master`, **`5f1fc36` (`fourth commit`)** caught our eye—it added a hint line to `msg.txt` that was later deleted in `fifth commit` (`eb1b126`):

```diff
commit 5f1fc3655e07e2844f63f34623cec417301bc118
Author: ster_!n <ster--n@gitworld.example>
Date:   Tue Jan 7 01:36:43 2025 +0530

    fourth commit

diff --git a/msg.txt b/msg.txt
--- a/msg.txt
+++ b/msg.txt
@@ -1,3 +1,4 @@
 Hello Participant!
 Welcome to Shaastra CTF 2025!!
 We are glad you are here
+This Commit helps you find 2nd part of flag
```

**Thought Cycle:**  
Every other commit on `master` had sequential authors (`user1`, `user2`, `user3`, `user5`, `user6`, `user7`, `user8`, `user9`, `user10`). Commit #4 conspicuously skipped `user4` and instead used:
```text
Author: ster_!n <ster--n@gitworld.example>
```
Combining `Shaastra{m@` with `ster_!n` forms `Shaastra{m@ster_!n`—a clear l33tspeak word (`master_in`).  
**Recovered Part 2:** `ster_!n`

#### Step 5: Inspecting the `side` Branch
Next, we checked the remaining branch `side` (`f1d52f5`, `last commit`), which introduced a new file `flag.txt`:

```diff
commit f1d52f5f93d684a9a53b4dfea609deb81d719fbf
Author: user11 <user11@gitworld.example>
Date:   Tue Jan 7 01:45:29 2025 +0530

    last commit

diff --git a/flag.txt b/flag.txt
new file mode 100644
index 0000000..54f67a5
--- /dev/null
+++ b/flag.txt
@@ -0,0 +1 @@
+And here is the last part: _g1t_commit}
```

**Recovered Part 3:** `_g1t_commit}`

#### Step 6: Sanity-Checking the Working Tree (`git diff`)
Notice in the file explorer that `msg.txt` had an uncommitted modification (`M`). Running `git diff` showed only a year tweak (`2025!!` $\rightarrow$ `2027!!`), confirming it was not a hidden fourth piece.

---

## Final Flag Assembly

| Piece | Source | Value |
| --- | --- | --- |
| Part 1 | `master` — `9033644` (`seventh commit`, `msg.txt` diff) | `Shaastra{m@` |
| Part 2 | `master` — `5f1fc36` (`fourth commit`, `Author` metadata) | `ster_!n` |
| Part 3 | `side` — `f1d52f5` (`last commit`, `flag.txt`) | `_g1t_commit}` |

**Final Flag:** `Shaastra{m@ster_!n_g1t_commit}`
