"""Hung-resolver probe: the egress service's DoT lookups against real TLS resolvers in another
process that complete the handshake, read the query and never answer ("hung"), or answer at once
("fast").

    python -I -B dot_hang_probe.py <repo> first-hung [--lookups 64]
    python -I -B dot_hang_probe.py <repo> both-hung [--lookups 256] [--seconds 75]

``first-hung``: resolver 1 hung, resolver 2 fast; <lookups> lookups at once; reports each lookup's
time and the total. ``both-hung``: both hung; <lookups> lookups kept running at once for
<seconds> (each one that ends is replaced at once); samples this process's RssAnon every second,
without forcing a collection, and reports it with the most lookups and TLS connections at once.

The lookups go through the service's own path in <repo> (``dot.Lookups`` with
``dot.bound_tls_buffers``, as ``serve()`` wires them); a tree with only the earlier ``dot.Attempts``
runs through that instead, so the same probe shows the failure before the fix. Prints one JSON
object. The resolvers' certificate is a throwaway made for the run and deleted after it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

MiB = 1 << 20


def _anon_kib() -> int:
    for line in open("/proc/self/status"):
        if line.startswith("RssAnon:"):
            return int(line.split()[1])
    return 0


def _certificate(directory: Path) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dot.test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("dot.test")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    (directory / "dot.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "dot.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


async def _serve(repo: Path, certs: Path, modes: list[str]) -> None:
    """The resolvers (one per mode, ``hung`` or ``fast``); prints their ports, then writes the
    most connections held at once to ``certs/stats.json`` every 0.2 s until killed."""
    sys.path.insert(0, str(repo / "src" / "chutes-sandbox-egress"))
    from chutes_sandbox_egress import dns

    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certs / "dot.crt", certs / "dot.pem")
    held = {"now": 0, "peak": 0}

    def handler(mode):
        async def answer(reader, writer):
            held["now"] += 1
            held["peak"] = max(held["peak"], held["now"])
            try:
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                query = dns.parse_query(await reader.readexactly(size))
                if mode == "hung":
                    await reader.read()  # until the client goes away; never answers
                    return
                reply = dns.answer_a(query, "151.101.0.223")
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
            except Exception:  # noqa: BLE001 - a client that went away
                pass
            finally:
                held["now"] -= 1
                writer.close()

        return answer

    servers = [
        await asyncio.start_server(
            handler(mode), "127.0.0.1", 0, ssl=context, backlog=4096
        )
        for mode in modes
    ]
    print(" ".join(str(s.sockets[0].getsockname()[1]) for s in servers), flush=True)
    while True:
        (certs / "stats.tmp").write_text(json.dumps(held))
        os.replace(certs / "stats.tmp", certs / "stats.json")
        await asyncio.sleep(0.2)


def _service_resolve(dot, upstreams, context):
    """The service's lookup path in this tree, wired as ``serve()`` wires it: (resolve, lookups or
    attempts object)."""
    from chutes_sandbox_egress.__main__ import release_heap

    if hasattr(dot, "Lookups"):
        dot.bound_tls_buffers()
        lookups = dot.Lookups(release=release_heap)

        async def one(name):
            return await lookups.resolve(name, upstreams, context)

        return one, lookups
    attempts = dot.Attempts(idle=release_heap)  # the earlier tree (fails before the fix)

    async def one(name):
        return await dot.resolve(name, upstreams, context, attempts=attempts)

    return one, attempts


async def _probe(args) -> dict:
    repo = Path(args.repo)
    for package in (
        "chutes-sandbox-common",
        "chutes-sandboxd",
        "chutes-sandbox-egress",
    ):
        sys.path.insert(0, str(repo / "src" / package))
    from chutes_sandbox_egress import dot

    certs = Path(tempfile.mkdtemp(prefix="dot-hang-"))
    server = None
    try:
        _certificate(certs)
        modes = ["hung", "fast"] if args.mode == "first-hung" else ["hung", "hung"]
        server = subprocess.Popen(
            [sys.executable, "-I", "-B", __file__, str(repo), "serve", str(certs)]
            + modes,
            stdout=subprocess.PIPE,
            text=True,
        )
        ports = server.stdout.readline().split()
        upstreams = [
            {"address": "127.0.0.1", "port": int(p), "server_name": "dot.test"}
            for p in ports
        ]
        context = dot.client_context(certs / "dot.crt")
        one, limiter = _service_resolve(dot, upstreams, context)
        result = {
            "mode": args.mode,
            "design": type(limiter).__name__,
            "python": sys.version.split()[0],
        }
        if args.mode == "first-hung":

            async def timed(i):
                t0 = time.monotonic()
                try:
                    answer = await one(f"h{i}.example.com")
                except Exception as exc:  # noqa: BLE001 - reported
                    answer = type(exc).__name__
                return answer, time.monotonic() - t0

            t0 = time.monotonic()
            outcomes = await asyncio.gather(*(timed(i) for i in range(args.lookups)))
            seconds = sorted(s for _, s in outcomes)
            result.update(
                lookups=args.lookups,
                answered=sum(1 for a, _ in outcomes if a == ["151.101.0.223"]),
                total_seconds=round(time.monotonic() - t0, 2),
                median_seconds=round(seconds[len(seconds) // 2], 2),
                max_seconds=round(seconds[-1], 2),
            )
        else:
            from chutes_sandbox_egress.__main__ import release_heap

            release_heap()  # as the service does before it serves: the baseline is the idle one
            baseline = _anon_kib()
            samples, finished, deadline = [], [0], time.monotonic() + args.seconds

            async def worker(w):
                n = 0
                while time.monotonic() < deadline:
                    try:
                        await one(f"w{w}-{n}.example.com")
                    except Exception:  # noqa: BLE001 - every lookup fails here
                        pass
                    finished[0] += 1
                    n += 1

            async def sample():
                while time.monotonic() < deadline:
                    await asyncio.sleep(1)
                    samples.append(_anon_kib() - baseline)

            workers = [asyncio.ensure_future(worker(w)) for w in range(args.lookups)]
            await sample()
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            third = max(1, len(samples) // 3)
            result.update(
                lookups_at_once=args.lookups,
                seconds=args.seconds,
                lookups_finished=finished[0],
                baseline_kib=baseline,
                growth_kib_per_second=samples,
                peak_growth_mib=round(max(samples) / 1024, 1),
                first_third_peak_mib=round(max(samples[:third]) / 1024, 1),
                last_third_peak_mib=round(max(samples[-third:]) / 1024, 1),
            )
        result["limiter_peak"] = limiter.peak
        result["releases"] = getattr(limiter, "released", None)
        stats = json.loads((certs / "stats.json").read_text())
        result["resolver_connections_peak"] = stats["peak"]
        return result
    finally:
        if server is not None:
            server.kill()
            server.wait()
        shutil.rmtree(certs, ignore_errors=True)


def main() -> None:
    if len(sys.argv) > 2 and sys.argv[2] == "serve":
        asyncio.run(_serve(Path(sys.argv[1]), Path(sys.argv[3]), sys.argv[4:]))
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("repo")
    parser.add_argument("mode", choices=["first-hung", "both-hung"])
    parser.add_argument("--lookups", type=int, default=None)
    parser.add_argument("--seconds", type=float, default=75.0)
    args = parser.parse_args()
    if args.lookups is None:
        args.lookups = 64 if args.mode == "first-hung" else 256
    print(json.dumps(asyncio.run(_probe(args))), flush=True)


if __name__ == "__main__":
    main()
