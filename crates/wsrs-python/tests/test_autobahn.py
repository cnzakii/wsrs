"""The Autobahn|TestSuite against wsrs in both directions.

`fuzzingclient` drives a wsrs echo server and `fuzzingserver` is driven by a
wsrs echo client, each once assembling whole messages (agent `wsrs`) and once
echoing piece by piece (agent `wsrs-partial`). The endpoints are built on the
Python binding, so the core and the binding are both under test.

The suite runs in Docker and takes minutes, so the tests carry the `autobahn`
marker, which a plain `pytest` deselects. Without Docker they fail.

    uv run --locked pytest -m autobahn
    AUTOBAHN_CASES="1.* 7.*" uv run --locked pytest -m autobahn -k server
"""

import asyncio
import contextlib
import json
import os
import pathlib
import shutil

import pytest
import wsrs

pytestmark = pytest.mark.autobahn

# crossbario/autobahn-testsuite 25.10.1, the last build of the suite, by digest.
IMAGE = (
    "crossbario/autobahn-testsuite@"
    "sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074"
)
CONTAINER = "wsrs-autobahn"
REPORTS = pathlib.Path(__file__).parent / "autobahn-reports"
SERVER_PORT, FUZZER_PORT = 9002, 9001
AGENTS = {"wsrs": False, "wsrs-partial": True}
DEFLATE = wsrs.Deflate()

# INFORMATIONAL cases (7.1.6, 7.13.1, 7.13.2) are reported but never graded.
ACCEPTED = {"OK", "INFORMATIONAL"}


async def read_head(reader: asyncio.StreamReader) -> tuple[bytes, list]:
    """The first line and the header fields of an HTTP/1.1 message head."""
    first, *lines = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
    fields = [line.split(b":", 1) for line in lines if line]
    return first, [(name, value.strip()) for name, value in fields]


def write_head(writer: asyncio.StreamWriter, first: str, headers: list) -> None:
    lines = [first.encode(), *(name + b": " + value for name, value in headers)]
    writer.write(b"\r\n".join(lines) + b"\r\n\r\n")


async def finish(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(ConnectionError):
        await writer.wait_closed()


async def echo(
    connection: wsrs.Connection,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    answer: bool = True,
) -> list[str]:
    """Echoes data messages until the connection is over; returns the texts.

    With `answer=False` nothing is echoed: wstest takes a text message on a
    connection that runs no case as a command.
    """
    texts = []
    while True:
        try:
            data = await asyncio.wait_for(reader.read(1 << 16), timeout=30)
        except (TimeoutError, ConnectionError):
            data = b""
        if data:
            connection.receive_data(data)
        else:
            connection.receive_eof()
        for event in connection.events():
            # Not open once the transport ended.
            answering = answer and connection.state is wsrs.State.OPEN
            match event:
                case wsrs.Text(text, finished):
                    texts.append(text)
                    if answering:
                        connection.send_text(text, fin=finished)
                case wsrs.Binary(payload, finished) if answering:
                    connection.send_binary(payload, fin=finished)
        try:
            writer.write(connection.data_to_send())
            await writer.drain()
        except ConnectionError:
            break
        if connection.state is wsrs.State.CLOSED:
            break
    await finish(writer)
    return texts


def connection(
    role: wsrs.Role, accepted: wsrs.Accepted, partial: bool
) -> wsrs.Connection:
    return wsrs.Connection(
        role,
        deflate=accepted.deflate,
        max_message_size=None,
        max_fragments=None,
        partial_messages=partial,
    )


async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        request, headers = await read_head(reader)
    except (asyncio.IncompleteReadError, ConnectionError):
        await finish(writer)
        return
    try:
        accepted = wsrs.server_handshake(headers, deflate=DEFLATE)
    except wsrs.InvalidRequest as error:
        write_head(writer, f"HTTP/1.1 {error.status} Rejected", error.headers)
        await finish(writer)
        return
    write_head(writer, "HTTP/1.1 101 Switching Protocols", accepted.headers)
    partial = request.split()[1].startswith(b"/partial")
    await echo(connection(wsrs.Role.SERVER, accepted, partial), reader, writer)


async def connect(path: str, partial: bool = False) -> list[str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", FUZZER_PORT)
    try:
        offer = wsrs.client_handshake(deflate=DEFLATE)
        host = (b"host", f"127.0.0.1:{FUZZER_PORT}".encode())
        write_head(writer, f"GET {path} HTTP/1.1", [host, *offer.headers])
        status, headers = await read_head(reader)
        accepted = offer.verify(int(status.split()[1]), headers)
        client = connection(wsrs.Role.CLIENT, accepted, partial)
        return await echo(client, reader, writer, answer=path.startswith("/runCase"))
    finally:
        await finish(writer)


async def docker(*arguments: str) -> None:
    # wstest prints a line per case; it is kept beside the reports.
    with (REPORTS / "docker.log").open("ab") as log:
        process = await asyncio.create_subprocess_exec(
            "docker", *arguments, stdout=log, stderr=log
        )
        if code := await process.wait():
            raise RuntimeError(f"docker {arguments[0]} exited {code}, see {log.name}")


async def wstest(mode: str, spec: dict, *options: str) -> None:
    config = REPORTS / f"{mode}.json"
    config.write_text(json.dumps(spec))
    await docker(
        "run",
        "--rm",
        "--name",
        CONTAINER,
        "--platform",
        "linux/amd64",
        "--volume",
        f"{REPORTS}:/reports",
        # Unbuffered, so the log shows the last case even if wstest dies.
        "--env",
        "PYTHONUNBUFFERED=1",
        # wstest runs on PyPy, which makes its GC nursery half the "cache
        # size" in /proc/cpuinfo once that is over 8 MB (pypy/pypy,
        # rpython/memory/gc/env.py). Intel CI runners report their 480 MB L3
        # there, and wstest grows until the OOM killer stops it; 4 MB is the
        # size PyPy picks on AMD runners, which report the L2.
        "--env",
        "PYPY_GC_NURSERY=4MB",
        *options,
        IMAGE,
        "wstest",
        "--mode",
        mode,
        "--spec",
        f"/reports/{mode}.json",
    )


async def fuzz_server(cases: list[str]) -> None:
    server = await asyncio.start_server(serve, "0.0.0.0", SERVER_PORT)
    host = f"ws://host.docker.internal:{SERVER_PORT}"
    spec = {
        "outdir": "/reports/server",
        "servers": [
            {"agent": agent, "url": host + ("/partial" if partial else "/")}
            for agent, partial in AGENTS.items()
        ],
        "cases": cases,
    }
    async with server:
        # Linux needs the name spelled out; Docker Desktop defines it already.
        await wstest(
            "fuzzingclient", spec, "--add-host", "host.docker.internal:host-gateway"
        )


async def fuzz_client(cases: list[str]) -> None:
    spec = {
        "url": f"ws://0.0.0.0:{FUZZER_PORT}",
        "outdir": "/reports/client",
        "cases": cases,
    }
    publish = f"127.0.0.1:{FUZZER_PORT}:{FUZZER_PORT}"
    fuzzer = asyncio.create_task(wstest("fuzzingserver", spec, "--publish", publish))
    try:
        for _ in range(120):
            if fuzzer.done():
                fuzzer.result()  # Raises what stopped Docker.
            try:
                (count,) = await connect("/getCaseCount")
                break
            except (OSError, asyncio.IncompleteReadError, ValueError, IndexError):
                await asyncio.sleep(0.5)
        else:
            raise RuntimeError("the fuzzing server did not start")
        for agent, partial in AGENTS.items():
            for case in range(1, int(count) + 1):
                await connect(f"/runCase?case={case}&agent={agent}", partial)
            await connect(f"/updateReports?agent={agent}")
    finally:
        if not fuzzer.done():
            await docker("stop", CONTAINER)
        await fuzzer


def failures(side: str) -> list[str]:
    """The cases of one direction that did not end as `ACCEPTED` lists."""
    index = json.loads((REPORTS / side / "index.json").read_text())
    # A fuzzer that reached nobody reports nothing, which is not a pass.
    failed = [f"{agent}: no results" for agent in AGENTS if not index.get(agent)]
    for agent, results in sorted(index.items()):
        for case, result in results.items():
            behavior, close = result["behavior"], result["behaviorClose"]
            if behavior not in ACCEPTED or close not in ACCEPTED:
                failed.append(f"{agent} {case}: {behavior}, close {close}")
    return failed


@pytest.mark.parametrize("side", ["server", "client"])
def test_every_case_of_the_suite_passes(side: str) -> None:
    cases = os.environ.get("AUTOBAHN_CASES", "*").split()
    REPORTS.mkdir(exist_ok=True)
    # The reports of an earlier run must not stand in for this one's.
    shutil.rmtree(REPORTS / side, ignore_errors=True)

    asyncio.run({"server": fuzz_server, "client": fuzz_client}[side](cases))

    assert failures(side) == []
