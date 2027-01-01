# CogniEdufy

CogniEdufy turns the chatbot you already use into a tutor that remembers what you
know. It connects as an MCP connector. Your chatbot writes the lessons and
questions, and CogniEdufy tracks your progress, schedules reviews and picks what
to practise next.

Your learning data is stored in your own Google Drive, Dropbox or OneDrive, not on
our servers. CogniEdufy is free and open source under the MIT licence.

## How it works

- You add the connector to ChatGPT, Claude or another MCP client and sign in with
  a storage provider.
- You tell the chatbot what you want to learn. It builds a course map of small
  concepts and their prerequisites.
- Each answer you give updates a knowledge estimate (BKT) and a review schedule
  (FSRS). The next activity comes from those estimates, not from the chat history.
- Concepts you have learnt come back for review before you forget them.

## Connect your chatbot

1. Open your chatbot's connector settings and add a custom connector with the
   address `https://<your host>/mcp`.
2. Sign in when the chatbot asks, and choose Google Drive, Dropbox or OneDrive.
3. Start a chat: "I want to learn Go concurrency." The chatbot creates the course
   and asks its first question.

Works on phones too, in any chatbot app that supports custom MCP connectors.

## Your data

CogniEdufy writes a few small JSON files to an app-only folder in your storage. It
cannot see the rest of your files.

| File | What it holds |
| --- | --- |
| `courses/<id>.json` | Course map, knowledge estimates, answers and review dates |
| `memory.json` | Notes about you and summaries of past sessions |
| `profile.json` | Your device, goal and preferred language |

The connector keeps nothing between requests. To leave, remove CogniEdufy's access
in your storage account settings and delete its app data there.

## What the chatbot can do

| Area | Tools |
| --- | --- |
| Courses | `create_course`, `add_concepts`, `list_courses` |
| Learning | `get_next_activity`, `record_interaction`, `close_session` |
| Progress | `get_learner_state`, `check_mastery`, `get_misconceptions` |
| Assessments | `prepare_assessment_attempt`, `submit_assessment_attempt`, `transfer_challenge` |
| Self-awareness | `calibration_check`, `record_calibration_result`, `record_affect` |
| Memory | `get_memory_state`, `update_learner_memory`, `update_learner_profile` |
| Institutions | `join_institution`, `share_progress`, `set_progress_sharing`, `claim_badge`, `leave_cohort` |

Assessments use a rubric fixed before the learner answers, so a pass cannot be
decided after the fact.

## Run it

```bash
cargo build --release --bin cogniedufy-connector
```

The connector needs a public HTTPS address and one registered storage app per
provider. [docs/deploy.md](docs/deploy.md) covers both, plus Docker.

For a desktop MCP client, run it over stdio with a local folder as storage:

```bash
cogniedufy-connector stdio --data-dir ~/CogniEdufy
```

## Institutions

Schools and training teams can run the optional hub (`cogniedufy-hub`) to manage
members, cohorts and course catalogues. A learner joins a cohort from the chat with
the hub address the institution gives them. Their full history stays in their own
storage; only per-concept summaries they agree to share go to the hub. Badges are
Open Badges 3.0 credentials the learner keeps in their storage.

## Repository

| Path | Contents |
| --- | --- |
| `crates/connector` | The MCP server and its tools |
| `crates/engine` | Learning engine: BKT, FSRS, prerequisite graphs, activity selection |
| `crates/store` | Google Drive, Dropbox, OneDrive and local folder storage |
| `crates/auth` | Sign-in for MCP clients |
| `crates/hub` | Institution hub |

[docs/crates.md](docs/crates.md) explains how the crates fit together.

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Licence

[MIT](LICENSE). A project from Keuro Lab.
