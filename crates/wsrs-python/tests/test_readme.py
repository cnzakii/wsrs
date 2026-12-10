"""The README's Python examples run, print what it shows, and work."""

import asyncio
import contextlib
import io
import re
import socket
from pathlib import Path
from typing import Any

import pytest
from wsrs import Binary, Close, Connection, Role, State, Text, client_handshake

README = Path(__file__).resolve().parents[3] / "README.md"
# A Python block, and the text block right after it that shows its output.
BLOCK = re.compile(r"```python\n(.*?)```(?:\n\n```text\n(.*?)```)?", re.S)


@pytest.fixture(scope="module")
def readme() -> dict[str, Any]:
    """Run every Python block in order in one namespace, as a reader would."""
    namespace: dict[str, Any] = {"__name__": "readme"}
    for code, expected in BLOCK.findall(README.read_text()):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exec(code, namespace)
        if expected:
            assert output.getvalue() == expected, code
    return namespace


def test_the_blocks_print_what_the_readme_shows(readme: dict[str, Any]) -> None:
    assert "echo" in readme
    assert "accept" in readme


def test_the_handshake_and_the_loop_echo_over_a_socket(
    readme: dict[str, Any],
) -> None:
    async def run() -> list[object]:
        offer = client_handshake(subprotocols=["chat"])
        status, headers, server = readme["accept"](offer.headers)
        assert status == 101
        client = Connection(Role.CLIENT, deflate=offer.verify(status, headers).deflate)

        server_socket, client_socket = socket.socketpair()
        echo = asyncio.create_task(
            readme["echo"](server, *await asyncio.open_connection(sock=server_socket))
        )
        reader, writer = await asyncio.open_connection(sock=client_socket)
        client.send_text("héllo")
        client.send_binary(b"bytes")
        client.close()
        writer.write(client.data_to_send())

        events = []
        while client.state is not State.CLOSED:
            data = await asyncio.wait_for(reader.read(65536), 5)
            if data:
                client.receive_data(data)
            else:
                client.receive_eof()
            events.extend(client.events())
        writer.close()
        await echo
        return events

    assert asyncio.run(run()) == [Text("héllo"), Binary(b"bytes"), Close(1000)]
