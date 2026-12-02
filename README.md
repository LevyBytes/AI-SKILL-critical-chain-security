# Critical Chain Security Agent Skill

![Critical Chain Security agent skill: Findings + Primitives, Chain Composition, Critical Validation](.github/readme-banner.png)

Gives Claude Code, Codex and other coding agents a workflow for authorized security review that looks past single findings. Evidence-backed findings become explicit attacker capabilities and deployment conditions. A deterministic composer then searches for multi-step paths across trust boundaries, and only paths that survive end-to-end validation, including single findings held to the same gate, are reported as critical. Every scanner, build, harness, stand-in and browser tool runs inside an OpenVMM guest, never on the host. Around that core, the skill carries the work every audit repeats: a target screen and a novelty and design-intent check before any lab, a proof harness standard with fixed-release checks, repeated trials and loopback stand-ins for third-party components, an affected-range procedure, reproducible CVSS 4.0 receipts and severity cards, a private report template, a vendor-response record and a research disclosure template.

## Install

These commands make a skills folder, copy this skill into it, and link it into the folders Claude Code and Codex load skills from. Linking saves storage space: every agent and project uses the one copy in the skills folder instead of keeping a duplicate of its own, and an update to that copy reaches all of them. The example keeps the skills folder at `D:\dev\SKILLS` on Windows and `~/dev/SKILLS` on Linux, and names it with an environment variable, `DEVSKILLS`; any folder works. Copying the repository needs [Git](https://git-scm.com/downloads).

<details>
<summary>Windows directions - expand for commands</summary>

These commands run in PowerShell.

[`install_skill.py`](https://github.com/LevyBytes/AI-skill-drafting/blob/HEAD/scripts/install_skill.py), from the skill-drafting skill, does every step in this section in one run. It needs Python 3.12 or newer and Git. It prints each step as it goes; without `--apply` it prints the plan and changes nothing.

This downloads `install_skill.py` into the current folder:

```powershell
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/LevyBytes/AI-skill-drafting/HEAD/scripts/install_skill.py" -OutFile install_skill.py
```

This installs the skill: it saves `DEVSKILLS` as `D:\dev\SKILLS` for your Windows account when it is not saved yet, makes the folders, copies the repository into `SKILLS\critical-chain-security` and links it into `~/.claude/skills` and `~/.agents/skills`. Open a new terminal afterwards so it has `DEVSKILLS`:

```powershell
python install_skill.py --repository https://github.com/LevyBytes/AI-SKILL-critical-chain-security --skills-root "D:\dev\SKILLS" --apply
```

To run each step yourself instead:

This saves `DEVSKILLS` for your Windows account, so every terminal opened from now on has it:

```powershell
setx DEVSKILLS "D:\dev\SKILLS"
```

This sets `DEVSKILLS` in the current terminal too, since `setx` reaches only terminals opened afterwards:

```powershell
$env:DEVSKILLS = "D:\dev\SKILLS"
```

This makes the `dev` folder on drive D:, and changes nothing if it already exists:

```powershell
New-Item -ItemType Directory -Force -Path "D:\dev"
```

This makes the `SKILLS` folder inside `dev`, at the path `DEVSKILLS` holds:

```powershell
New-Item -ItemType Directory -Force -Path $env:DEVSKILLS
```

This copies the skill's repository into a folder of the skill's own name, `critical-chain-security`, without the repository's `AI-SKILL-` prefix:

```powershell
git clone https://github.com/LevyBytes/AI-SKILL-critical-chain-security "$env:DEVSKILLS\critical-chain-security"
```

Linking takes four commands, which make the agents' skills folders and link the skill into them. [`link_skills.py`](https://github.com/LevyBytes/AI-skill-drafting/blob/HEAD/scripts/link_skills.py), from the skill-drafting skill, does all four in one run, and these two commands use it instead.

This copies the skill-drafting skill, which holds the script, into `SKILLS` the same way:

```powershell
git clone https://github.com/LevyBytes/AI-skill-drafting "$env:DEVSKILLS\skill-drafting"
```

This links the skill into `~/.claude/skills` and `~/.agents/skills`, making either folder when it is missing. The script reads the skills folder from `DEVSKILLS`, needs Python 3.12 or newer, and links every skill in `SKILLS` when `--skill` is left out:

```powershell
python "$env:DEVSKILLS\skill-drafting\scripts\link_skills.py" --skill critical-chain-security --apply
```

Without the script, these four commands do the same by hand:

This makes Claude Code's personal skills folder, `~/.claude/skills`, and changes nothing if it already exists:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.claude\skills"
```

This links the skill into it as a directory junction, a Windows folder link that needs no administrator rights, so Claude Code loads the copy in `SKILLS`:

```powershell
New-Item -ItemType Junction -Path "$HOME\.claude\skills\critical-chain-security" -Target "$env:DEVSKILLS\critical-chain-security"
```

This makes Codex's personal skills folder, `~/.agents/skills`, and changes nothing if it already exists:

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.agents\skills"
```

This links the skill into it the same way, so Codex loads the same copy:

```powershell
New-Item -ItemType Junction -Path "$HOME\.agents\skills\critical-chain-security" -Target "$env:DEVSKILLS\critical-chain-security"
```

</details>

<details>
<summary>Linux directions - expand for commands</summary>

These commands run in bash.

[`install_skill.py`](https://github.com/LevyBytes/AI-skill-drafting/blob/HEAD/scripts/install_skill.py), from the skill-drafting skill, does every step in this section in one run. It needs Python 3.12 or newer and Git. It prints each step as it goes; without `--apply` it prints the plan and changes nothing.

This downloads `install_skill.py` into the current folder:

```sh
curl -fsSLO https://raw.githubusercontent.com/LevyBytes/AI-skill-drafting/HEAD/scripts/install_skill.py
```

This installs the skill: it saves `DEVSKILLS` as `~/dev/SKILLS` in your shell's startup file when it is not saved yet, makes the folders, copies the repository into `SKILLS/critical-chain-security` and links it into `~/.claude/skills` and `~/.agents/skills`. Open a new terminal afterwards so it has `DEVSKILLS`:

```sh
python3 install_skill.py --repository https://github.com/LevyBytes/AI-SKILL-critical-chain-security --skills-root ~/dev/SKILLS --apply
```

To run each step yourself instead:

This saves `DEVSKILLS` in `~/.bashrc`, so every terminal opened from now on has it:

```sh
echo 'export DEVSKILLS="$HOME/dev/SKILLS"' >> ~/.bashrc
```

This sets `DEVSKILLS` in the current terminal too, since bash reads `~/.bashrc` only when a terminal starts:

```sh
export DEVSKILLS="$HOME/dev/SKILLS"
```

This makes the `dev` folder in your home folder, and changes nothing if it already exists:

```sh
mkdir -p ~/dev
```

This makes the `SKILLS` folder inside `dev`, at the path `DEVSKILLS` holds:

```sh
mkdir -p "$DEVSKILLS"
```

This copies the skill's repository into a folder of the skill's own name, `critical-chain-security`, without the repository's `AI-SKILL-` prefix:

```sh
git clone https://github.com/LevyBytes/AI-SKILL-critical-chain-security "$DEVSKILLS/critical-chain-security"
```

Linking takes four commands, which make the agents' skills folders and link the skill into them. [`link_skills.py`](https://github.com/LevyBytes/AI-skill-drafting/blob/HEAD/scripts/link_skills.py), from the skill-drafting skill, does all four in one run, and these two commands use it instead.

This copies the skill-drafting skill, which holds the script, into `SKILLS` the same way:

```sh
git clone https://github.com/LevyBytes/AI-skill-drafting "$DEVSKILLS/skill-drafting"
```

This links the skill into `~/.claude/skills` and `~/.agents/skills`, making either folder when it is missing. The script reads the skills folder from `DEVSKILLS`, needs Python 3.12 or newer, and links every skill in `SKILLS` when `--skill` is left out:

```sh
python3 "$DEVSKILLS/skill-drafting/scripts/link_skills.py" --skill critical-chain-security --apply
```

Without the script, these four commands do the same by hand:

This makes Claude Code's personal skills folder, `~/.claude/skills`, and changes nothing if it already exists:

```sh
mkdir -p ~/.claude/skills
```

This links the skill into it as a symbolic link, so Claude Code loads the copy in `SKILLS`:

```sh
ln -s "$DEVSKILLS/critical-chain-security" ~/.claude/skills/critical-chain-security
```

This makes Codex's personal skills folder, `~/.agents/skills`, and changes nothing if it already exists:

```sh
mkdir -p ~/.agents/skills
```

This links the skill into it the same way, so Codex loads the same copy:

```sh
ln -s "$DEVSKILLS/critical-chain-security" ~/.agents/skills/critical-chain-security
```

</details>

## Use

Ask your agent for a security review of a codebase you are authorized to test; it loads the skill when a task matches. You can also call it by name with `/critical-chain-security` in Claude Code or `$critical-chain-security` in Codex.

- "Which of these three projects in my scope should I audit first?"
- "Before I build a lab, has this behavior already been reported, or is it documented as intended?"
- "Can these two findings chain, or do their tenant and deployment contexts conflict?"
- "Write a verifier for this transition that meets the proof harness standard, and check it against the fixed release."
- "Draft the private vulnerability report for this validated chain."
- "The fix shipped; draft the research disclosure."

## What's inside

| Step | Reference | Covers |
| --- | --- | --- |
| 1. Authority and containment | [Safe authority boundaries](references/safe-authority-boundaries.md) | Authorization gate, the OpenVMM guest requirement and the few helpers allowed on the host, limits on evidence claims; opened before every task |
| 2. Novelty and design intent | [Novelty check](references/novelty-check.md) | A side-by-side screen of candidate targets; advisories, issues, discussions, release notes, documentation and commits checked before any lab; design-intent, novelty and visibility verdicts |
| 3. Baseline scan | [Codex Security baseline](references/codex-security-baseline.md) | Planning Codex Security Standard or Deep scans inside the OpenVMM guest and handing their artifacts to chain analysis unchanged |
| 4. Primitive ledger | [Primitive ledger](references/primitive-ledger.md) | Each finding as capabilities, preconditions, effects, context, confidence and evidence, plus deployment conditions for trusted components |
| 5. Composition | [Chain composition](references/chain-composition.md) | Graph search for single-step, multistep and conditional paths, rejecting context conflicts and invented links |
| 6. Validation | [Chain validation](references/chain-validation.md) | Transition closure table, synthetic stand-ins, the critical-only reporting gate and the report contents |
| 7. Lab and proof | [Lab phases](references/lab-phases.md), [Proof harness standard](references/proof-harness-standard.md), [Stand-in components](references/stand-in-components.md) | Phase order inside the OpenVMM guest with network states; result block, exit codes, controls, assertions, build digests, transcripts, repeated trials, fixed-release checks and hidden processes for every verifier; loopback stand-ins for third-party components, with their transitions kept deferred |
| 8. Affected range | [Affected version range](references/affected-version-range.md) | Signatures across releases, branches and commits, with the judgment calls code movement needs |
| 9. Reporting | [Reporting](references/reporting/INDEX.md) | CVSS 4.0 scoring with alternatives, severity cards, the private report, the vendor's response and the research disclosure |
| Optional | [OpenVMM-only Interceptor adapter](references/interceptor-vm-adapter.md) | Planning browser evidence inside an authorized OpenVMM guest with an isolated profile |

| Tool | What it does |
| --- | --- |
| `scripts/compose_chains.py` | Reads a reviewed ledger and writes deterministic candidate chains, marking conditional ones and blocking critical candidates whose conditions lack evidence. |
| `scripts/novelty_check.py` | Screens candidate targets side by side, and writes a dated novelty receipt: an offline plan and documentation scan, or read-only GitHub queries on request, then validates the judgments. |
| `scripts/source_permalinks.py` | Turns the ledger's `path:start-end` evidence into commit-pinned links and checks every range in a local tree. |
| `scripts/range_check.py` | Compares exported version trees against vulnerable and fixed code signatures, without running Git. |
| `scripts/proof_harness.py` | A standard-library harness library for verifiers, with repeated trials, hidden bounded commands, redacted transcripts and loopback stand-ins, plus a checker for any result block and a vulnerable-against-fixed comparison. |
| `scripts/calculate_severity.py` | Writes CVSS 4.0 receipts naming every Base selection, for one vector or a severity case with alternatives, scored by your pinned checkout of FIRST's calculator. |
| `scripts/render_cvss_card.py` | Renders a 1280 x 480 severity card and alt text from a verified receipt, with an optional headless PNG capture. |
| `assets/` | Ledger schema and two examples, a novelty receipt, a severity case, range signatures, a card spec, a stand-in spec, the card, verifier, report, vendor-response and `RESEARCH_DISCLOSURE.md` templates |
| `evals/` | Eleven activation cases and thirteen task cases with scoring instructions; model-based runs are recorded as not run until scored |

Every script needs Python 3.12 or later and its standard library only, and runs no Git command, target code or proof; 76 synthetic tests in `scripts/tests/` make no external network request and may run on the host. See the [script command reference](references/script-command-reference.md). A candidate chain is not a validated vulnerability. Codex Security, Interceptor, OpenVMM and the FIRST calculator are approved external dependencies; this skill neither bundles nor installs them, their use needs separate authorization, and Codex Security, Interceptor and the calculator run only inside an OpenVMM guest.

## When agents load this skill

Use when reviewing an authorized codebase for high-impact security chains, screening candidate targets and checking prior reports and documented design intent before lab work, normalizing findings into attacker capabilities and deployment conditions, composing weak primitives across trust boundaries, validating whether a single finding or an end-to-end chain reaches critical impact, writing deterministic proof harnesses with fixed-release checks, repeated trials and loopback stand-ins for third-party components, bracketing affected version ranges, scoring CVSS 4.0 with reproducible receipts and severity cards, preparing private vulnerability reports, following up on a vendor's response, publishing research disclosures, orchestrating Codex Security Standard or Deep scans, or planning optional Interceptor browser evidence, with every scanner, build, harness, stand-in and browser tool inside an OpenVMM guest, never on the host.

## The work behind the references

This independent derivative adapts evidence, scan-artifact, validation, and attack-path concepts from OpenAI Codex Security and adds a cross-finding primitive graph, deterministic composition helper, stricter critical-only validation gate, and OpenVMM-only testing and browser-evidence route. The novelty check, deployment conditions, one-step gate, harness standard and reporting tools come from a real coordinated-disclosure audit and its [post-evaluation](https://github.com/LevyBytes/AI-SKILL-critical-chain-security/discussions/1). The [source provenance](references/source-provenance.md) records the upstream sources, changes, exclusions, and license context. It is not affiliated with or endorsed by OpenAI, Hacker Valley Media, Microsoft or FIRST.

## Contributing

Pull requests are accepted from approved contributors only. To propose a fix or a feature, first open an issue that describes the change your pull request would make, such as a composition rule that accepts an invalid link or a reference that no longer matches upstream Codex Security. The maintainer reviews the issue and your GitHub account, then approves or declines. New maintainers are approved the same way. See [CONTRIBUTING](.github/CONTRIBUTING.md).

## Sources and license

Skill reference documentation is interpreted content for use in open source projects. Check against [official documentation sources](https://github.com/openai/codex-security) when dealing with defects or issues that may come up from interpreting this skill's references.

Licensed under **Apache-2.0**; see [LICENSE](LICENSE). Part of the [Agent Kaizen](https://github.com/LevyBytes/agent-kaizen) skill library.
