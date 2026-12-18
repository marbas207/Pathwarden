# Tasks, step by step

Each task in the app, then on the command line. Examples use the **Demo**
environment, or **Lab** where a real domain controller is needed.

## Try the demo

![Trying the demo in the app](images/ui-demo.gif)

### In the app

1. Run `pathwarden ui`.
2. On **Home**, click **Try the demo**.
3. Wait for the analysis. The run page opens on **Overview**.

### On the command line

```sh
pathwarden demo -o demo-report.html
```

`-i demo:` reads the demo collection in any command.

## Analyze a collection

![Analyzing a collection in the app](images/analyze-a-collection.gif)

### In the app

1. In the rail, click **Analyze**, then **A previous collection**.
2. Under **1 What to analyze**, drop the `.zip` or click **browse**.
3. Under **2 Where it goes**, check the environment.
4. Click **Start analysis**.

### On the command line

```powershell
pathwarden run -i C:\Collections\20261001020000_BloodHound.zip --save
```

`--save` records the run in the environment, as the app does.

## Collect from Active Directory

![Collecting from Active Directory in the app](images/collect-from-ad.gif)

### In the app

1. In the rail, click **Analyze**.
2. **Where**: check the **Domain** and the **Domain controller**. Click
   **Next**.
3. **Who**: choose **Use my Windows account** or **Enter a user and
   password**. Click **Next**.
4. **How deep**: choose **Quick** (the directory only) or **Full** (adds
   sessions and local groups). Click **Next**.
5. **Check**: wait for the check to pass. Click **Next**.
6. **Collect**: click **Start collecting**. The run page opens when the
   analysis finishes.

### On the command line

```powershell
pathwarden collect --domain scale.local --output C:\Temp\collect --save
```

Add `--scope all` for a Full collection, or `--user NAME --ldaps` for a
user and password.

More: [Collecting](collect.md).

## Read the report

![Reading the report in the app](images/read-the-report.gif)

### In the app

1. In the rail, click **Runs** and open a run.
2. Read **Overview**. Click the ⓘ beside a number for what it means.
3. Open **Findings**, then a finding for its attack path.
4. To share it, click **Download report**.

### On the command line

```sh
pathwarden posture -i demo:
pathwarden report  -i demo: -o report.html
```

## Follow the remediation path

![Following the remediation path in the app](images/follow-the-remediation-path.gif)

### In the app

1. On a run page, open **Remediation path**.
2. Open a step for what to change and which findings it closes.
3. Open a rule's **How to fix this kind of finding** for its guide.

### On the command line

```sh
pathwarden plan -i demo: --top 5
pathwarden findings -i demo: --by-fix
pathwarden guide PW-006
```

## Retest a finding

### In the app

1. On a run page, open **Findings**.
2. Click **Retest** on the finding's row.
3. Choose **Sign in as**. For a finding in another domain or forest,
   **Change** shows each domain's domain controller and **Other account**.
4. Click **Retest now**. The verdict is **Fixed ✓**, **Still open** or
   **Can't tell**.

### On the command line

```powershell
pathwarden retest targeted --finding PW-006-8ae0b31a46eacada --env Lab
pathwarden retest -i C:\Temp\collect --env Lab
```

More: [Retesting a finding](ui.md#retesting-a-finding).

## Accept a risk

![Accepting a risk in the app](images/accept-a-risk.gif)

### In the app

1. On **Findings**, open the finding.
2. Click **Accept risk**.
3. Type the **Reason** and, if needed, a **Review by** date.
4. Click **Accept risk**. It applies from the next analysis.

### On the command line

```powershell
pathwarden config risk accept --finding PW-006-5ca8fbd0a56628a3 --reason "Service account, reviewed quarterly" --review-by 2027-03-31 --env Demo
```

`--rule PW-011` in place of `--finding` accepts a whole rule.

More: [Actions on a finding](ui.md#actions-on-a-finding).

## Run a finding action

### In the app

1. On **Findings**, open the finding.
2. Click the action (after the built-in buttons; past three, under **More
   actions**).
3. Fill in what it asks for. **See exactly what's sent** shows the
   request; **Test only** makes it a dry run.
4. Click **Start**, then **Close**. The record's chip shows under the
   finding's title, and the run is in the finding's **Activity**.

### On the command line

```powershell
pathwarden action list --fingerprint PW-006-5ca8fbd0a56628a3 --env Demo
pathwarden action run PW-006-5ca8fbd0a56628a3 --action service-desk/open --input note="DBA team owns it" --env Demo
```

Set up the programs on **Plugins and actions** (**Add**) or with
`pathwarden action add`: [Using finding actions](finding-actions.md).

More: [Finding actions](ui.md#finding-actions).

## Set a rule's severity

![Setting a rule's severity in the app](images/rule-severity.gif)

### In the app

1. In the rail, click **Settings**, then **Rules**.
2. Pick the rule's severity.
3. Click **Save rules**. It applies from the next analysis.

### On the command line

```sh
pathwarden config rules set --severity PW-002=critical --env Demo
```

## Add to Tier Zero

### In the app

1. In the rail, click **Settings**. **Additional Tier Zero** is first.
2. Search for an object and pick it, or type a name pattern such as
   `T0-*`: `*` stands for any characters and `?` for exactly one. A pattern
   matches the users, computers and groups whose name or distinguished name
   fits it. While you type, the
   preview says how many objects of the latest run it matches, how many of
   them are already Tier Zero, and shows up to 20 of them.
3. Click **Add pattern** (or **Add**). A pattern that matches more than a
   tenth of the latest run's objects asks first: **Add it anyway** or
   **Cancel**.
4. Click **Save Tier Zero**, then **Re-analyze with current settings** to
   see the paths and findings with it now. Nothing is collected again.
   Re-analyzing reads the collection files again, so it needs them on this
   computer. Pathwarden keeps the latest run's collection from 1.0.0-rc.5
   on. A run analyzed with an earlier release, or loaded from the run
   history, has none: the app says the collection is gone, and you collect
   again or analyze the same files again instead.

### On the command line

```powershell
pathwarden config tier-zero add "T0-*" --env Lab
pathwarden config tier-zero list --env Lab
pathwarden run --save -i run:latest --env Lab
```

`add` prints the pattern's preview. A pattern that matches nothing yet is
added, and applies when matching objects appear. A pattern that matches
more than a tenth of the latest run's objects needs
`--force`, and so does a name that matches no object. `list` marks patterns `(pattern)`. `-i run:latest` reads the
latest run's collection again (`run:<ID>` names another run whose
collection was kept).

A `pathwarden.toml` with a pattern is saved as format 2: Pathwarden
releases before 1.0.0-rc.5 refuse it instead of reading `T0-*` as a name
([File formats](dev/formats.md#settings)).

## Explore a path

![Exploring a path in the app](images/explore-a-path.gif)

### In the app

1. On a run page, click **Explore**.
2. Click **Previous** and **Next** to page through the findings.
3. Search for an object and pick it.
4. Click **Path to Tier Zero** or **Who can reach it**.

### On the command line

```sh
pathwarden path  -i demo: --from SVC-00040@SCALE.LOCAL
pathwarden reach DA-ADMIN21@SCALE.LOCAL --env Demo
```

More: [Exploring a run](ui.md#exploring-a-run).

## Schedule nightly runs

![Scheduling nightly runs in the app](images/schedule-nightly-runs.gif)

### In the app

1. Under **Automate**, click **Schedule**, then **Windows server** or
   **Linux server**.
2. Under **Based on run**, pick a run and click **Use this
   run**.
3. Fill in **Folder on the server**, **Service account (gMSA)** or **Sign
   in as**, and **Time**. Click **Update the files**.
4. Download each file. An administrator copies them to the server and runs
   the commands shown.

### On the command line

```powershell
pathwarden schedule --domain scale.local --folder C:\Pathwarden --account 'SCALE\svc-pathwarden$' --at 02:00 --output .\schedule
```

More: [Run on a schedule](running.md#run-on-a-schedule).

## Set up ticketing

![Setting up ticketing in the app](images/set-up-ticketing.gif)

### In the app

1. Under **Automate**, click **Plugins and actions**, then **Add**.
2. Click **ServiceNow tickets** or **Jira tickets**, then **Next**. Keep
   **Every finding, on each scheduled run**, and click **Next**.
3. Fill in the address and what to create:
   - ServiceNow: **Instance URL**, **Create** and **Open tickets for**.
   - Jira: **Jira address**, **Jira** (Cloud or Data Center), **Project
     key**, **Issue type** and **Open issues for**.
4. Under **Sign in with**, type the names of the environment variables that
   hold the secrets. For Jira Cloud that is your Atlassian email and an
   [API token](https://id.atlassian.com/manage-profile/security/api-tokens).
5. Check the **Safety limits** (the defaults suit most domains) and click
   **Save**.
6. Set those variables where Pathwarden runs, and click **Test**.

### On the command line

```sh
pathwarden plugins add servicenow --instance https://example.service-now.com --min-severity high --env Demo
pathwarden plugins add jira --instance https://example.atlassian.net --project SEC --min-severity high --env Demo
```

Both take `--max-create` and `--max-resolve-percent` for the safety
limits.

More: [Output plugins](plugins.md).

## Keep the run history in a shared place

### In the app

1. Under **Automate**, click **History storage**, then **Start a new run
   history**.
2. Choose **A folder** and type the **Folder**, or **A git repository** and
   fill in the **Repository URL** and **Branch**. Never put a password in
   the URL.
3. Click **Save**. For git, click **Sync now**, and **Sign in** if asked.

### On the command line

```powershell
pathwarden history storage set --git https://git.example.com/sec/pathwarden-state.git --branch main
```

More: [History storage](ui.md#history-storage).

## Use environments

![Using environments in the app](images/environments.gif)

### In the app

1. Open the environment menu at the top of the rail, and click an
   environment to switch.
2. To add one, under **New environment**, choose **Its history**, type the
   **Name** and the **Domains**, and click **Create and switch to it**.

### On the command line

```sh
pathwarden env create "Lab" --domains "lab.scale.local" --use
```

`--env NAME` on any command uses that environment.

More: [Environments](ui.md#environments).

## Add OpenGraph or AzureHound data

![Adding OpenGraph sources in the app](images/opengraph-sources.gif)

### In the app

1. In the rail, click **Analyze**, then **A previous collection**.
2. Add the AD collection and the OpenGraph or AzureHound files together.
3. Check **Detected sources**, then click **Start analysis**.

### On the command line

```sh
pathwarden report -i corp-sharphound.zip -i taskhound_opengraph.json -i azurehound.json -o report.html
```

More: [OpenGraph data](opengraph.md), [Entra ID](entra.md).

## Build an evidence pack

![Building an evidence pack in the app](images/evidence-pack.gif)

### In the app

1. On a run page, open **Download** and choose **Evidence pack…**.
2. Under **Compared with**, pick the earlier run.
3. The first time, click **Create a key**.
4. Click **Make evidence pack**.

### On the command line

```powershell
pathwarden evidence key new
pathwarden evidence --run 20261027-191300-a1b2c3 --env Lab
```

More: [Evidence packs](evidence.md).

## Export findings

![Exporting findings in the app](images/export-findings.gif)

### In the app

1. On a run page, open **Download** and choose **Findings file…**.
2. Pick **SARIF 2.1.0** or **DefectDojo**.
3. Click **Download**.

### On the command line

```sh
pathwarden export sarif --run 20261027-191300-a1b2c3 --env Lab -o findings.sarif
```

More: [Integrations](integrations.md).

## Find out why something failed

### In the app

1. Beside a failed collection's error, or on a failed action's **Activity**
   entry, click **Open log**. The job's log opens in your text editor.
2. After Pathwarden stopped unexpectedly, an amber dot shows by **Settings**:
   on **Settings › Logs**, click **Open crash report**, then **Dismiss**.
3. **Open logs folder** on the same card opens every log.

### On the command line

```powershell
pathwarden logs --last
pathwarden logs --crash --open
```

More: [Logs and crash reports](running.md#logs-and-crash-reports).
