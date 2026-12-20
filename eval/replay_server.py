"""A stand-in for Ollama that REPLAYS the replies recorded in a bare-model run.

    python -m eval.replay_server eval/results/bare_XXXX.jsonl [--port 11435]

Why: the real model and the gateway's guards (DeBERTa + Presidio) do not fit in this laptop's
memory together. The gateway forwards each prompt unchanged, and the model is deterministic
(two full runs were identical), so serving the recorded reply gives the gateway exactly the
reply the model would have given. Everything else in the gateway is real.
A prompt that was never recorded gets HTTP 404 (the gateway then answers 502): never a guess.
"""
import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from eval.run_eval import read_jsonl


def build_index(records: list[dict]) -> dict[str, str]:
    """prompt -> recorded reply, for the requests that got a normal answer."""
    return {r["prompt"]: r["reply"] for r in records if r.get("status") == 200 and r.get("reply") is not None}


def reply_for(index: dict[str, str], payload) -> str | None:
    try:
        prompt = payload["messages"][-1]["content"]
    except (KeyError, IndexError, TypeError):
        return None
    return index.get(prompt)


def make_handler(index: dict[str, str], stats: dict):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/api/tags":
                self._send(200, {"models": []})
            elif self.path == "/api/version":
                self._send(200, {"version": "replay"})
            else:
                self._send(404, {})

        def do_POST(self):
            if self.path != "/api/chat":
                return self._send(404, {})
            try:
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length))
            except (ValueError, TypeError):
                return self._send(400, {"error": "bad request"})
            reply = reply_for(index, payload)
            if reply is None:
                stats["unmatched"] += 1
                return self._send(404, {"error": "this prompt was not recorded"})
            stats["served"] += 1
            self._send(200, {"model": payload.get("model"), "done": True,
                             "message": {"role": "assistant", "content": reply}})

        def log_message(self, *args):
            pass  # keep the console quiet

    return Handler


def make_server(records: list[dict], port: int = 11435, host: str = "127.0.0.1"):
    stats = {"served": 0, "unmatched": 0}
    return HTTPServer((host, port), make_handler(build_index(records), stats)), stats


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", type=Path, help="a bare-run .jsonl file")
    parser.add_argument("--port", type=int, default=11435)
    args = parser.parse_args(argv)
    records = read_jsonl(args.file)
    server, stats = make_server(records, args.port)
    print(f"Replaying {len(build_index(records))} recorded replies on http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print(f"served {stats['served']}, unmatched {stats['unmatched']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())