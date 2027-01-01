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

## Run it

```bash
cargo build --release --bin cogniedufy-connector
```

The connector stores nothing itself, so any host that serves HTTPS will do. See
[docs/deploy.md](docs/deploy.md). For a desktop MCP client, run it against a local
folder:

```bash
cogniedufy-connector stdio --data-dir ~/CogniEdufy
```

## Repository

| Path | Contents |
| --- | --- |
| `crates/connector` | The MCP server and its tools |
| `crates/engine` | Learning engine: BKT, FSRS, prerequisite graphs, activity selection |
| `crates/store` | Google Drive, Dropbox, OneDrive and local folder storage |
| `crates/auth` | Sign-in for MCP clients |
| `crates/hub` | Optional institution hub for schools and training teams |

[docs/crates.md](docs/crates.md) lists the tools, the stored files and how the
crates fit together.

## Licence

[MIT](LICENSE). A project from Keuro Lab.
