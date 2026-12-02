# Test guide

These tests show whether our system makes the right decisions and how many
requests it can handle. They run the same way on Windows, macOS and Linux.
You don't need AWS, an API key or a Keylime server.

## 1. Set up your computer

1. Install [Git](https://git-scm.com/downloads) and Docker:
   - **Windows or Mac:** install [Docker Desktop](https://docs.docker.com/get-started/get-docker/), then open it and wait until it says it is running.
     On Windows, use its default WSL 2 mode. (nono still needs the
     [Linux VM](../../docs/windows-vm-setup.md), but these tests don't use nono.)
   - **Linux:** install Docker Engine and the Docker Compose plugin.
2. Get the code. Replace `BRANCH` with the branch we're working on:

   ```
   git clone https://github.com/ec528-fall26/zero-trust.git
   cd zero-trust
   git switch BRANCH
   ```

3. Check that everything works:

   ```
   docker compose run --rm tests check
   ```

The first run downloads what it needs, so it takes longer. Your setup is ready
when the last line says **`Your setup works.`** The unit tests print some
warnings and errors on purpose, so look at the last line.

Run every command from the main `zero-trust` folder. The commands are the same
in PowerShell, Terminal and Linux. You don't need to install Node, Python or
Make, and you don't need to rebuild after changing code or tests. If the Docker
setup changes, the runner tells you to run `docker compose build tests`.

## 2. Run tests

| What you want to do | Command |
| --- | --- |
| See the tests | `docker compose run --rm tests list` |
| Try one quickly | `docker compose run --rm tests run request-cases --quick` |
| Run one fully | `docker compose run --rm tests run request-cases` |
| Run all of them (about 3 minutes on our Mac) | `docker compose run --rm tests run all` |

`--quick` only checks that a test works. **Don't report its speed numbers.**

| Test | What it tells us |
| --- | --- |
| `request-cases` | Do good, unclear and bad requests launch, wait or get blocked as they should? |
| `emilia-load` | How many receipts can EMILIA check per minute? |
| `pipeline-load` | How many requests can the gate and node finish when Keylime answers right away? |
| `slow-keylime` | What happens if Keylime checks take 1.2 s and only 8 can run at once? **This delay is simulated and isn't an AWS result.** |

## 3. Understand the results

Each run prints a table and the name of its folder in `build/bench/`. That
folder contains:

- `table.csv`: the main results, which you can open in Excel or Google Sheets
- `result.json`: all results, settings, code version and computer details, but no computer name, username or folder paths

| Column | Meaning |
| --- | --- |
| At once | Number of different approved requests sent together |
| Finished | Requests that succeeded within the time limit |
| Per minute | Middle (median) completion rate across the batches. This measures short bursts, not a full minute of steady traffic. |
| Median ms / p95 ms | Half of the successful requests finished within the median time, and 95% within the p95 time. Failed requests aren't included, so check **Finished** too. |
| Approvals wasted | Approvals that were used up even though the job never ran |
| Extra launches | Duplicate job starts. **This must be 0.** |
| Result | `too much` means at least 3 of every 5 batches missed the success target. |

`Safety and correctness checks: PASS` can appear even when a load level says
`too much`. That means we found a speed limit, but nothing unsafe happened. If
it says `FAIL`, find the problem before using the results.

In `request-cases`, `bad` requests can be `Blocked` or `Waiting` (not enough
valid approvals), but their **Job starts must be 0**.

## 4. Add or change a test

You only need to edit JSON for these changes. Each test and request case has its
own file, which makes it less likely that we'll edit the same one. Misspelled or
missing settings stop the run and show which file to fix.

### Add a request case

1. Copy a similar file in [`cases/`](cases/) and rename it, such as
   `bad-my-new-case.json`. Use lowercase letters, numbers and dashes. New files
   are found automatically.
2. Change its settings. This one checks that approval for one machine doesn't
   work on another:

   ```json
   {
     "title": "Target changed after approval",
     "group": "bad",
     "why": "Approval for one machine must not work on another.",
     "approvals": ["operator", "security"],
     "changeAfterApproval": { "target": "another-node" },
     "expect": {
       "result": "blocked",
       "stoppedBy": "gate",
       "reason": "action_hash_mismatch"
     }
   }
   ```

3. Run `docker compose run --rm tests run request-cases --quick`.

Decide what **should** happen before you run it. If the case fails, find out
why. Don't change `expect` just to make it pass.

| Setting | What it does |
| --- | --- |
| `title` | Names the case |
| `group` | `good`, `unclear` (people must decide) or `bad` |
| `why` | Explains why the case matters |
| `approvals` | Who signs, in order: `operator`, `security`, `reviewer` or `stranger` (not allowed to approve). Use `[]` for nobody. |
| `expect.result` | `launched` (exactly one job start), `waiting` or `blocked` (both mean no job starts) |
| `expect.stoppedBy` | Where it stops: `watcher`, `approvals`, `gate` or `node`. Required unless it launches. Use `approvals` with `waiting`. |
| `expect.reason` | Optional: the exact reason, as shown under `observed` in `result.json` |
| `agentRequest` | Optional: changes the agent's `target`, `input_name`, `expected_input_sha256`, `operation` or `schema_version`. `unexpected_field` adds an extra field. The available inputs are `input.txt` and `scratch-notes.txt`. |
| `changeAfterApproval` | Optional: changes part of the approved action: `target`, `operation`, `artifact_sha256`, `input_sha256`, `policy_version` or `occurrence_id` |
| `swapInputAfterApproval` | Optional: use `true` to replace the file on the node after approval |
| `approvalAgeSeconds` | Optional: makes the approval this many seconds old |
| `keylime` | Optional: changes the stand-in's `status` (`PASS` or `FAIL`) or `ageSeconds` |
| `send` | Optional: sends copies of the same request, such as `{ "times": 10, "together": true }`. If one launches, the gate must refuse all the others. |
| `repeats` | Optional: changes how many times this case runs in a full test |

### Add a load test

Copy a load test in [`tests/`](tests/) (any file there except
`request-cases.json`) and rename it. The new file name becomes the test name.

| Setting | What it does |
| --- | --- |
| `title`, `question` | Name the test and say what it should answer |
| `type` | Use `load` |
| `system` | `emilia` (gate only) or `pipeline` (gate and node) |
| `levels` | How many requests to send at once, from lowest to highest (maximum 200) |
| `batches`, `minimumRequests` | Each level runs until it reaches both minimums |
| `timeLimitSeconds` | Requests that take longer count as failed |
| `requiredSuccessPercent` | Success rate each batch needs |
| `simulatedKeylime` | Optional, `pipeline` only: sets the delay (`checkMilliseconds`) and how many checks can run at once (`maximumChecksAtOnce`) |

### Add something JSON can't do

| Change | File |
| --- | --- |
| A new setting | `lib/config.mjs`, plus the file that uses it |
| What happens in a request case | `lib/cases.mjs` |
| How load is sent or measured | `lib/load.mjs` |
| How we call the real system | `lib/pipeline.mjs` |
| The local node or Keylime stand-in | `../local_node.mjs` |
| Tables, saving and comparisons | `lib/output.mjs` |

Keep test code out of `src/`, which holds the real system. If you change the
runner, add a test to `tests-js/bench.test.mjs`. **Run `check` before you push.**

## 5. Share your work

**Share tests:** create a branch, run `check`, commit your changes, push the
branch and open a pull request. Ask your teammate to run `check` too.

**Share results:**

1. Commit all code and test changes.
2. Run the full test without `--quick`, and copy the run name it prints.
3. Save it with a clear name:

   ```
   docker compose run --rm tests save RUN-NAME pipeline-before-kim-laptop
   ```

4. Commit the new file in `results/bench/`.

Quick, failed or uncommitted runs can't be saved, and saved results can't be
overwritten. This lets us trace every saved number back to its code.

**Compare load test results:**

```
docker compose run --rm tests compare BEFORE-NAME AFTER-NAME
```

Use saved names or run names. For a fair before-and-after comparison, run the
**same test on the same computer** and close other heavy programs. Run it a few
times to see how much the numbers change. Different computers should make the
same decisions, but their speeds will vary. The command warns you if the test or
recorded computer details changed. It can't detect everything, such as other
programs running.

## 6. Fix common problems

| Problem | Fix |
| --- | --- |
| `Cannot connect to the Docker daemon` | Open Docker Desktop, wait until it's running, and try again. |
| `no configuration file provided` | Go to the main `zero-trust` folder, which contains `compose.yaml`. |
| `permission denied` for Docker on Linux | Follow Docker's [Linux setup steps](https://docs.docker.com/engine/install/linux-postinstall/). |
| `EACCES` or `permission denied` for `build/` on Linux | Your user ID may not be 1000. Run `export BENCH_UID=$(id -u) BENCH_GID=$(id -g)`, then try again in the same terminal. If `build/` belongs to another user, change its owner back to you. |
| `the Docker setup has changed` | Run `docker compose build tests`, then try again. |
| An error names a file in `tests/` or `cases/` | Fix the setting named in the error. |
| A result can't be saved | Read the reason shown. Usually, you need to commit your changes and run the full test again. |
| It says its Git version could not be read, but everything is committed | Use a normal `git clone`. Docker can't read the Git information in a `git worktree`. |
| The Docker download fails | Check your internet or VPN and try again. Only setup needs internet. The tests run without it. |

Don't put keys, passwords or real personal data in tests or results.

## 7. What these tests don't prove

They use the real watcher, signature checks, EMILIA gate, permits, launch records
and node code. The workload is still a checksum of a small file. They don't use:

- **Real Keylime, a TPM or AWS.** Keylime's status comes from a local stand-in.
- **Real people.** Test keys sign automatically, so signing times don't measure
  human approvals. For an unclear request, we check that it waits for enough
  approvals, not whether people make a good decision.
- **nono or a live AI agent.** The runner writes the agent's request itself.
- **One controller handling many requests.** Each load request has its own
  approval setup and gate. Gates in a batch share one receipt store. Load tests
  also skip the watcher, which `request-cases` does test.

The [design document](../../docs/design-document.md) explains the experiments
that use nono, AI agents, real people and AWS.
