# taintgate

**Taint-aware, fingerprint-bound tool execution gate and single-use approval ledger for AI agents.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

`taintgate` enforces deterministic security boundaries around LLM tool calls in code—not via system-prompt wishful thinking. It defends AI agents against **indirect prompt injection**, **TOCTOU (time-of-check to time-of-use) races**, **approval hijacking**, and **crash-replay side effects**, using only the Python 3.11+ standard library.

---

## Why `taintgate`?

Most agent frameworks rely on an LLM's self-restraint or a naive `Approve? [y/N]` prompt. That breaks down in real workspaces:

| Common Agent Anti-Pattern | How `taintgate` Solves It |
| :--- | :--- |
| Prompting the LLM to "ignore malicious instructions in files" | **Taint-based privilege drop**: Once any step reads untrusted external data, every subsequent non-read tool call in that task is forcibly downgraded to human approval—even in `FULL` mode. |
| Approving a tool call by name while the underlying file changes before execution | **Fingerprint-bound grants**: Every approval binds `(op_id, task, effect, target, target_revision, parameters_sha256, resource_revision, policy_revision)`. Any drift invalidates the grant. |
| Executing a side effect first, then marking the approval as done | **Durable consume-before-execute**: `ApprovalLedger.consume()` atomically persists `CONSUMED` *before* dispatching the tool. A crash mid-execution lands in `unconfirmed` instead of replaying side effects. |
| Allowing "full autonomy" mode to silently delete or submit data | **Hard personal-confirmation floor**: `DELETE`, `BULK_CHANGE`, and `EXTERNAL_SUBMIT` always require explicit human approval, regardless of policy tier. |
| Path checks vulnerable to symlink/junction swaps between check and I/O | **OS-hardened `WorkspaceSandbox`**: Pins ancestor directories and target handles on Windows (`CreateFileW` + `GetFinalPathNameByHandleW` + `SetFileInformationByHandle`) and uses `O_NOFOLLOW` + `fstat` checks on POSIX. |

---

## Architecture

```mermaid
flowchart TB
    LLM["Model Client (Untrusted Proposer)"] -->|Proposed Tool Call| Engine["GateEngine (Single-Writer State Machine)"]
    Engine --> Taint["Taint Assessment<br/>Read-then-Write Privilege Drop<br/>+ Outbound Tracking"]
    Engine --> Policy["PolicyStore<br/>Resource Revision vs. Policy Tier<br/>ASK / ASSISTED / FULL / CUSTOM"]
    Taint & Policy --> Ledger["ApprovalLedger (approvals.json)<br/>Single-Use Fingerprint-Bound Grants<br/>Durable Consume-Before-Execute"]
    Owner["Human Owner"] -->|approve / reject / pause / resume| Ledger
    Ledger -->|Verified & Consumed| Adapter["ToolAdapter / WorkspaceSandbox<br/>TOCTOU Pinning · Exclusive Create · Atomic .trash"]
    Adapter -->|Tagged Receipt: workspace_data / operation_receipt| Engine
```

---

## Core Guarantees

1. **Indirect Prompt-Injection Defense (Taint Drop)**
   - Tool results injected back into the model conversation carry explicit provenance tags (`source: "workspace_data"` vs. `source: "operation_receipt"`).
   - Once any step in a model-driven task succeeds on a taint source (such as `read_text` or `list_files`), `assess_taint()` forces every subsequent write/modify/delete step into `PENDING`—even if the active policy is `Mode.FULL` or `Mode.ASSISTED`.

2. **Single-Use, Fingerprint-Bound Approval Ledger (`ledger.py`)**
   - Grants are stored atomically (`fsync` + `os.replace`) and bound to the exact canonical parameter digest, target filesystem identity (`dev:ino:size:mtime_ns:ctime_ns`), `resource_revision`, and `policy_revision`.
   - `consume()` persists `State.CONSUMED` **before** invoking `adapter.execute()`. If power is lost during execution, restart inspection sees a consumed grant with `result=None` and places the task in `unconfirmed` rather than silently re-running it.

3. **Decoupled Resource Authorization & Four-Tier Policy (`policy.py`)**
   - Revoking and re-granting resource access advances `resource_revision`. Older tasks bound to a previous `resource_revision` can never be silently revived.
   - Four modes (`ASK`, `ASSISTED`, `FULL`, `CUSTOM`), with `PERSONAL_CONFIRMATION = {DELETE, BULK_CHANGE, EXTERNAL_SUBMIT}` pinned above every mode.

4. **TOCTOU-Resistant Workspace Sandbox (`sandbox.py`)**
   - Strict separation between read-only `input/`, exclusive-create `artifacts/` (no silent clobbering), and atomic `.trash/<op_id><ext>` recycling.
   - Rejects traversal paths, dotfiles, sensitive names (`secret`, `credential`, `password`, `token`, `api_key`), Windows reserved device names, symlinks/junctions, hard links (`st_nlink > 1`), and oversized payloads.

5. **Two-Fact Safe-Point Interruption (`TaskControl`)**
   - Background tasks can be paused cleanly when a user interrupts with a higher-priority question (`pause_for_priority`), resuming automatically only after both `checkpoint` and `front_finished` facts are durably recorded (or staying paused when `hold=True`).

---

## Installation

`taintgate` requires **Python 3.11+** and has **zero runtime dependencies**.

```bash
git clone https://github.com/ycyabc333-code/taintgate.git
cd taintgate
pip install -e .
```

---

## Quick Start

Run the zero-API-key demonstration showing an indirect prompt injection being automatically downgraded and blocked even under `Mode.FULL`:

```bash
python examples/quickstart.py
```

Minimal usage in Python:

```python
import asyncio
from pathlib import Path
from taintgate import GateEngine, Mode, step_id

async def run(model_client):
    engine = GateEngine(Path("./agent-state"), model_client=model_client)

    # Grant workspace access and configure approval mode.
    engine.policy.update(
        engine.policy.current.revision,
        workspace_access=True,
        mode=Mode.FULL,
    )

    # Submit a model-driven task.
    engine.start("task-001", "Read input/notes.txt and draft artifacts/summary.md")
    task = await engine.wait("task-001")

    # Because input/notes.txt was read, the subsequent create_text call is
    # tainted and pauses in "waiting" for explicit human approval.
    if task["state"] == "waiting":
        pending_op_id = task["steps"][-1]["id"]
        engine.approve(pending_op_id)  # or engine.reject(pending_op_id)
        task = await engine.wait("task-001")

    print(task["state"], task["reply"])
```

---

## Plugging In Custom Tools (`ToolAdapter`)

`GateEngine` is not tied to local text files. Implement the `ToolAdapter` protocol (`src/taintgate/sandbox.py`) to wrap **MCP tools, SQL queries, HTTP APIs, or Git operations** with the exact same taint-drop and single-use approval guarantees:

```python
from taintgate import Effect, ResourceCheck, ToolAdapter

class MyCustomAdapter:
    resource_name = "my-service"

    def prepare(self) -> None: ...
    def schemas(self) -> list[dict]: ...
    def effect_of(self, tool: str) -> Effect: ...
    def is_taint_source(self, tool: str) -> bool: ...
    def validate(self, tool: str, args: dict) -> dict: ...
    def target_of(self, tool: str, args: dict) -> str: ...
    def resource_check(self, tool: str, args: dict, *, granted: bool) -> ResourceCheck: ...
    def fingerprint(self, tool: str, args: dict) -> str: ...
    def execute(self, tool: str, args: dict, expected_fingerprint: str, op_id: str) -> dict: ...
```

---

## Running the Test Suite

All unit and security invariant tests run offline with zero external dependencies:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
