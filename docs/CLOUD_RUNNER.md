# Cloud runner (no PC needed)

`.github/workflows/factory-cloud-runner.yml` runs owner-approved tasks on GitHub Actions with the same loop as the PC (`run_owner_attempt.py`: Builder, Docker checks, Inspector, QA, repair, publish, PR). The PC mode is unchanged and remains a backup.

## Safety boundaries

- **Off by default.** Nothing runs until the owner merges `factory/runner/cloud-activation.json` (`kind: factory_cloud_activation_v1`, `approved_by: tim_brydges`, at most 31 days).
- **Which tasks run.** Only tasks whose owner approval landed on main on or after `approved_since`. Tasks already delivered are skipped: either a `factory/<task>-NNN` branch exists on bonus-library, or the task's acceptance test is already on bonus-library main.
- **Spending caps.** There is a daily cap (at most US$20), a monthly cap (at most US$100) and a per-task attempt cap.
  - Each batch's full limit is written to the `factory-runner-state` ledger and pushed before any paid call.
  - If that push fails, nothing is spent.
  - A run that crashes is counted at its full limit.
- **Never merges, releases or deploys.** Approved work arrives as a bonus-library pull request for the owner to merge.
- **Failure alerts.** A stopped or failed task fails the job, and GitHub emails the owner.
- **Uncertain outcomes are never retried automatically.**
  - Attempt summaries are kept under `results/` on the `factory-runner-state` branch. They contain no secrets.
  - When an attempt ends uncertain (for example `NEEDS_RECONCILIATION`), its task is skipped and the job keeps failing.
  - This lasts until the owner reviews it and its attempt id is added to `reconciled` in the activation record.
- **One run at a time.** Runs never overlap (`concurrency`). Do not run the PC runner at the same time.

## One-time owner setup (phone browser)

1. In timscodefactory, go to **Settings → Environments → New environment** and name it `factory-cloud`.
2. In that environment, add these secrets:

   | Secret | What to put in it |
   | --- | --- |
   | `FACTORY_OPENAI_API_KEY` | Your OpenAI key |
   | `FACTORY_ANTHROPIC_API_KEY` | Your Anthropic key |
   | `FACTORY_GOOGLE_API_KEY` | Your Google key |
   | `FACTORY_SOURCE_APP_KEY` | The full `.pem` text of a private key for the `timbrydges-factory-bonus-source` app (generate a new key on the app's settings page) |
   | `FACTORY_BONUS_LIBRARY_TOKEN` | A fine-grained token for `timbrydges/bonus-library` only, with Contents and Pull requests set to read/write |

3. Add the variable `FACTORY_SOURCE_APP_CLIENT_ID`: the app's Client ID, shown on the same settings page.
   - `FACTORY_SOURCE_INSTALLATION_ID` is optional and defaults to 173585570.
4. Give the sign-off. The agent then writes the activation record in a pull request, and the owner merges it.

After setup, each newly approved task runs automatically when its approval is merged. The runner also checks every 3 hours (about a minute, with no keys used, when nothing is eligible), and can be started by hand from **Actions → factory-cloud-runner → Run workflow**.

## Approving tasks from GitHub (no chat session needed)

1. **Drafting.** After each run, the runner works out which feature tasks are newly ready (their dependencies have merged on bonus-library) and drafts them.
   - It opens one pull request named **"Factory: approve newly ready tasks"** that lists each task's approval phrase.
   - Nothing is approved, run or spent at this stage.
   - It opens no second drafts pull request while one is still open.
2. **Approving.** On that pull request, the owner comments one phrase per comment, exactly as written.
   - `factory-owner-approval.yml` records the approval only if all of these hold:
     - the comment is new;
     - it comes from the owner's own account (GitHub id 214414801);
     - it is on an open `factory-drafts/` pull request in this repository;
     - it is exactly one current phrase. The phrase binds the task's contract digest.
   - The drafts branch may change only Factory intake data, so the workflow runs main's code.
   - Anything else changes nothing and gets a "No approval was recorded" reply.
3. **Running.** The owner merges the pull request, and the cloud runner then runs the approved tasks within its caps.

**One-time setting:** go to Settings → Actions → General → Workflow permissions and tick **"Allow GitHub Actions to create and approve pull requests"**. GitHub needs this so the runner can open the drafts pull request. The Factory never approves pull requests.
