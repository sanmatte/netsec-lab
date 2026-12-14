import asyncio
import hashlib
import os
import time
from collections.abc import Callable
from email.utils import formatdate
from typing import Any

import aioquic
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent
from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
import uvicorn

SERVER_NAME = "aioquic/" + aioquic.__version__

BIND = "0.0.0.0"
PORT = 4433
HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "server.crt")
KEY = os.path.join(HERE, "certs", "server.key")

app = FastAPI()


@app.api_route("/", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def root() -> str:
    return "ok"


@app.api_route("/proto", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def proto(request: Request) -> str:
    version = request.scope.get("http_version", "1.1")
    if version == "3":
        return "HTTP/3"
    if version in ("2", "2.0"):
        return "HTTP/2"
    return "HTTP/1.1"


@app.post("/hash", response_class=PlainTextResponse)
async def hash_body(request: Request) -> str:
    body = await request.body()
    return hashlib.sha256(body).hexdigest()


@app.middleware("http")
async def alt_svc(request: Request, call_next):
    response = await call_next(request)
    if request.scope.get("http_version") != "3":
        response.headers["alt-svc"] = 'h3=":4433"'
    return response


class HttpRequestHandler:
    """Runs the ASGI application for a single HTTP/3 request stream."""

    def __init__(
        self,
        *,
        connection: H3Connection,
        scope: dict,
        stream_ended: bool,
        stream_id: int,
        transmit: Callable[[], None],
    ) -> None:
        self.connection = connection
        self.queue: asyncio.Queue[dict] = asyncio.Queue()
        self.scope = scope
        self.stream_id = stream_id
        self.transmit = transmit

        if stream_ended:
            self.queue.put_nowait({"type": "http.request"})

    def http_event_received(self, event: H3Event) -> None:
        if isinstance(event, DataReceived):
            self.queue.put_nowait(
                {
                    "type": "http.request",
                    "body": event.data,
                    "more_body": not event.stream_ended,
                }
            )
        elif isinstance(event, HeadersReceived) and event.stream_ended:
            self.queue.put_nowait(
                {"type": "http.request", "body": b"", "more_body": False}
            )

    async def run_asgi(self, app: Any) -> None:
        await app(self.scope, self.receive, self.send)

    async def receive(self) -> dict:
        return await self.queue.get()

    async def send(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.connection.send_headers(
                stream_id=self.stream_id,
                headers=[
                    (b":status", str(message["status"]).encode()),
                    (b"server", SERVER_NAME.encode()),
                    (b"date", formatdate(time.time(), usegmt=True).encode()),
                ]
                + [(k, v) for k, v in message["headers"]],
            )
        elif message["type"] == "http.response.body":
            self.connection.send_data(
                stream_id=self.stream_id,
                data=message.get("body", b""),
                end_stream=not message.get("more_body", False),
            )
        self.transmit()


class HttpServerProtocol(QuicConnectionProtocol):
    """HTTP/3 and dispatches request streams to the FastAPI app."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._handlers: dict[int, HttpRequestHandler] = {}
        self._http: H3Connection | None = None

    def http_event_received(self, event: H3Event) -> None:
        if (
            isinstance(event, HeadersReceived)
            and event.stream_id not in self._handlers
        ):
            headers = []
            raw_path = b""
            method = ""
            for header, value in event.headers:
                if header == b":authority":
                    headers.append((b"host", value))
                elif header == b":method":
                    method = value.decode()
                elif header == b":path":
                    raw_path = value
                elif header and not header.startswith(b":"):
                    headers.append((header, value))

            if b"?" in raw_path:
                path_bytes, query_string = raw_path.split(b"?", maxsplit=1)
            else:
                path_bytes, query_string = raw_path, b""
            path = path_bytes.decode()

            client_addr = self._quic.get_peer_address()
            assert client_addr is not None
            client = (client_addr[0], client_addr[1])

            scope = {
                "client": client,
                "headers": headers,
                "http_version": "3",
                "method": method,
                "path": path,
                "query_string": query_string,
                "raw_path": raw_path,
                "root_path": "",
                "scheme": "https",
                "type": "http",
            }
            handler = HttpRequestHandler(
                connection=self._http,
                scope=scope,
                stream_ended=event.stream_ended,
                stream_id=event.stream_id,
                transmit=self.transmit,
            )
            self._handlers[event.stream_id] = handler
            asyncio.create_task(handler.run_asgi(app))
        elif (
            isinstance(event, (DataReceived, HeadersReceived))
            and event.stream_id in self._handlers
        ):
            handler = self._handlers[event.stream_id]
            handler.http_event_received(event)

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ProtocolNegotiated):
            if event.alpn_protocol in H3_ALPN:
                self._http = H3Connection(self._quic)

        # pass event to the HTTP layer
        if self._http is not None:
            for http_event in self._http.handle_event(event):
                self.http_event_received(http_event)


async def main() -> None:
    quic = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
    )
    quic.load_cert_chain(CERT, KEY)
    quic.max_data = 16 * 1024 * 1024
    quic.max_stream_data = 4 * 1024 * 1024

    tcp_config = uvicorn.Config(
        app,
        host=BIND,
        port=PORT,
        ssl_certfile=CERT,
        ssl_keyfile=KEY,
        http="h11",
        loop="asyncio",
    )

    tcp_server = uvicorn.Server(tcp_config)

    print(f"Listening on TCP and UDP port {PORT}")

    await asyncio.gather(
        tcp_server.serve(),
        serve(
            BIND,
            PORT,
            configuration=quic,
            create_protocol=HttpServerProtocol,
        ),
    )

if __name__ == "__main__":
    asyncio.run(main())
