"""Run the app the way production does, because caplog hides a missing handler."""

import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx2 as httpx

DOCKERFILE = Path(__file__).resolve().parents[1] / "Dockerfile"

# A public test PAN, never a real card.
SYNTHETIC_PAN = "4761739001010119"


def production_command(port: int) -> list[str]:
    """The Dockerfile's CMD, bound to localhost on the given port."""
    cmd_line = next(
        line for line in DOCKERFILE.read_text().splitlines() if line.startswith("CMD ")
    )
    cmd = json.loads(cmd_line.removeprefix("CMD "))
    cmd[cmd.index("--host") + 1] = "127.0.0.1"
    cmd[cmd.index("--port") + 1] = str(port)
    assert cmd[0] == "uvicorn"
    return [sys.executable, "-m", *cmd]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until_healthy(base_url: str, server: subprocess.Popen) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        assert server.poll() is None, "uvicorn exited before answering /health"
        try:
            if httpx.get(f"{base_url}/health").status_code == 200:
                return
        except httpx.TransportError:
            time.sleep(0.1)
    raise AssertionError("uvicorn did not answer /health within 20s")


def pan_digit_runs(min_length: int = 6) -> set[str]:
    return {
        SYNTHETIC_PAN[i : i + min_length]
        for i in range(len(SYNTHETIC_PAN) - min_length + 1)
    }


def test_explain_emits_one_metadata_line_on_stdout_under_uvicorn():
    port = free_port()
    server = subprocess.Popen(
        production_command(port),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        wait_until_healthy(base_url, server)
        response = httpx.post(
            f"{base_url}/explain", json={"hex": f"5A08{SYNTHETIC_PAN}", "kind": "tlv"}
        )
        assert response.status_code == 200
    finally:
        server.terminate()
        stdout, _ = server.communicate(timeout=10)

    metadata_lines = [line for line in stdout.splitlines() if "input_bytes" in line]
    assert len(metadata_lines) == 1, stdout
    line = metadata_lines[0]
    assert re.search(r"\b10\b", line), line
    assert "tlv" in line, line
    assert not any(run in stdout for run in pan_digit_runs()), stdout
