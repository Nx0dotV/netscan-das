"""Pure scanning logic for NetScan Pro (no Streamlit imports, so it is testable)."""
from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable

# Ordered by port so results and UI options are always consistently sorted.
SERVICES: dict[str, int] = {
    "SSH": 22,
    "Telnet": 23,
    "SMTP": 25,
    "HTTP": 80,
    "RDP": 3389,
    "VNC": 5900,
}

DNS_TIMEOUT_S = 5


def _clean_target(value: str) -> str:
    """Trim whitespace and tolerate pasted URLs like 'http://host:8080/path'."""
    value = value.strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    # Strip a trailing :port from hostnames / IPv4, but leave bare IPv6 alone.
    if value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    return value.strip("[]")


def resolve_target(value: str) -> str:
    """Resolve an IP literal or hostname to one numeric address.

    Prefers IPv4 (an unreachable AAAA record shouldn't mask a working host),
    bounds DNS lookup time, and rejects addresses that can't be a real host.
    """
    value = _clean_target(value)
    if not value:
        raise ValueError("Enter an IP address or hostname.")

    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        pool = ThreadPoolExecutor(max_workers=1)
        future = pool.submit(socket.getaddrinfo, value, None, type=socket.SOCK_STREAM)
        try:
            records = future.result(timeout=DNS_TIMEOUT_S)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target: {exc}") from exc
        except TimeoutError as exc:  # concurrent.futures.TimeoutError is TimeoutError on 3.11+
            raise ValueError("DNS lookup timed out.") from exc
        finally:
            pool.shutdown(wait=False)
        if not records:
            raise ValueError("The hostname did not resolve to an IP address.")
        records.sort(key=lambda r: r[0] != socket.AF_INET)  # IPv4 first (stable)
        ip = ipaddress.ip_address(records[0][4][0].split("%", 1)[0])

    if ip.is_unspecified or ip.is_multicast or ip == ipaddress.ip_address("255.255.255.255"):
        raise ValueError(f"{ip} is not a scannable host address.")
    return str(ip)


def check_tcp_port(address: str, service: str, port: int, timeout_s: float) -> dict:
    """Attempt one TCP connection and classify the result."""
    started = time.perf_counter()
    try:
        with socket.create_connection((address, port), timeout=timeout_s):
            status, details = "OPEN", "TCP connection accepted"
    except (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError):
        status, details = "CLOSED", "Connection refused or reset"
    except TimeoutError:  # socket.timeout is an alias of TimeoutError on 3.10+
        status, details = "NO RESPONSE", "Timed out; filtering or an unresponsive service is possible"
    except OSError as exc:
        status, details = "ERROR", str(exc)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "Service": service,
        "Port": port,
        "Status": status,
        # Latency is only meaningful when the host actually answered.
        "Response time (ms)": elapsed_ms if status in ("OPEN", "CLOSED") else None,
        "Details": details,
    }


def run_scan(
    address: str,
    service_names: Iterable[str],
    timeout_s: float,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> list[dict]:
    """Scan all services concurrently; results are returned sorted by port."""
    names = list(dict.fromkeys(service_names))  # de-duplicate, keep order
    if not names:
        return []

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=len(names)) as executor:
        future_to_name = {
            executor.submit(check_tcp_port, address, n, SERVICES[n], timeout_s): n
            for n in names
        }
        for done, future in enumerate(as_completed(future_to_name), start=1):
            name = future_to_name[future]
            try:
                results.append(future.result())
            except Exception as exc:  # defensive: a worker should never kill the scan
                results.append({
                    "Service": name, "Port": SERVICES[name], "Status": "ERROR",
                    "Response time (ms)": None, "Details": str(exc),
                })
            if on_progress:
                on_progress(done, len(names), name)

    return sorted(results, key=lambda r: r["Port"])
