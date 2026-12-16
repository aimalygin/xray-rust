#!/usr/bin/env python3
"""Check Gradle SHA-256 locks against canonical Maven checksum sidecars."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import itertools
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET


GOOGLE_PREFIXES = (
    "androidx.",
    "com.android",
    "com.google.android",
    "com.google.testing.platform",
)
GOOGLE_ROOT = "https://dl.google.com/dl/android/maven2"
CENTRAL_ROOT = "https://repo.maven.apache.org/maven2"
PLUGIN_ROOT = "https://plugins.gradle.org/m2"
VERIFIED_ORIGIN = "Canonical Maven repository (published sidecar verified)"
SHA1 = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MD5 = re.compile(r"^[0-9a-f]{32}$")


class VerificationError(Exception):
    pass


def repositories(group: str) -> tuple[str, ...]:
    if group.startswith(GOOGLE_PREFIXES):
        return GOOGLE_ROOT, CENTRAL_ROOT, PLUGIN_ROOT
    return CENTRAL_ROOT, GOOGLE_ROOT, PLUGIN_ROOT


def curl_arguments(url: str) -> list[str]:
    return [
        "curl",
        "--fail",
        "--location",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--retry",
        "3",
        "--connect-timeout",
        "10",
        "--max-time",
        "60",
        "--user-agent",
        "xray-rust-gradle-verifier/1.0",
        url,
    ]


def verify_remote(item: tuple[tuple[str, ...], str, str]) -> str:
    urls, expected_sha256, label = item
    failures = []
    for url in urls:
        try:
            verify_remote_url(url, expected_sha256, label)
            return label
        except VerificationError as error:
            failures.append(str(error))
    raise VerificationError(f"{label}: no canonical repository matched: {'; '.join(failures)}")


def download(url: str, destination: pathlib.Path) -> subprocess.CompletedProcess:
    # curl can truncate its --output file before retrying a partial transfer.
    # A stdout pipe cannot retract bytes already consumed by the verifier.
    return subprocess.run(
        [*curl_arguments(url), "--output", str(destination), "--write-out", "%{http_code}"],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def verify_remote_url(url: str, expected_sha256: str, label: str) -> None:
    try:
        with tempfile.TemporaryDirectory(prefix="xray-gradle-verify-") as directory:
            sidecar_path = pathlib.Path(directory) / "sidecar"
            artifact_path = pathlib.Path(directory) / "artifact"
            sidecar = ""
            sidecar_algorithm = ""
            request_errors = []
            # Some canonical Maven metadata artifacts publish only an MD5 sidecar.
            # The artifact itself is still fetched over HTTPS and must match the
            # independently recorded Gradle SHA-256; the sidecar binds it to the
            # canonical repository's published object.
            for algorithm, pattern in (("sha256", SHA256), ("sha1", SHA1), ("md5", MD5)):
                sidecar_result = download(f"{url}.{algorithm}", sidecar_path)
                if sidecar_result.returncode == 0:
                    fields = sidecar_path.read_text(encoding="ascii").split()
                    candidate = fields[0].lower() if fields else ""
                    if not pattern.fullmatch(candidate):
                        raise VerificationError(f"{label}: invalid canonical {algorithm} sidecar")
                    sidecar = candidate
                    sidecar_algorithm = algorithm
                    break
                # curl --fail exits 22 for HTTP errors. A missing sidecar
                # can be normal, but a rejected or interrupted request is
                # evidence of a failed download, not a missing checksum.
                status = sidecar_result.stdout.decode("ascii", errors="replace").strip()
                if sidecar_result.returncode != 22 or status not in ("404", "410"):
                    request_errors.append(
                        f"{algorithm} HTTP {status or 'unknown'} (curl {sidecar_result.returncode})"
                    )
            if not sidecar_algorithm:
                host = urllib.parse.urlsplit(url).hostname
                if request_errors:
                    raise VerificationError(
                        f"{label}: {host} checksum download failed: {', '.join(request_errors)}"
                    )
                raise VerificationError(f"{label}: canonical repository {host} has no checksum sidecar")
            result = download(url, artifact_path)
            if result.returncode != 0:
                raise VerificationError(
                    f"{label}: canonical download failed: "
                    f"{result.stderr.decode(errors='replace').strip()}"
                )
            published = hashlib.new(sidecar_algorithm, usedforsecurity=False)
            sha256 = hashlib.sha256()
            with artifact_path.open("rb") as artifact:
                while chunk := artifact.read(1024 * 1024):
                    published.update(chunk)
                    sha256.update(chunk)
    except (OSError, UnicodeError) as error:
        raise VerificationError(f"{label}: canonical download failed: {error}") from error
    if published.hexdigest() != sidecar:
        raise VerificationError(
            f"{label}: artifact differs from its canonical {sidecar_algorithm} sidecar "
            f"(expected {sidecar}, downloaded {published.hexdigest()})"
        )
    if sha256.hexdigest() != expected_sha256:
        raise VerificationError(
            f"{label}: artifact differs from Gradle SHA-256 metadata "
            f"(expected {expected_sha256}, downloaded {sha256.hexdigest()})"
        )


def parse_metadata(path: pathlib.Path, allow_generated: bool):
    root = ET.parse(path).getroot()
    namespace = {"v": root.tag.partition("}")[0].removeprefix("{")}
    verify_metadata = root.find("v:configuration/v:verify-metadata", namespace)
    if verify_metadata is None or verify_metadata.text != "true":
        raise VerificationError("Gradle metadata verification is not enabled")
    forbidden = root.find("v:configuration/v:trusted-artifacts", namespace)
    if forbidden is not None and list(forbidden):
        raise VerificationError("broad trusted-artifacts bypasses are forbidden")

    items = []
    for component in root.findall("v:components/v:component", namespace):
        group = component.attrib["group"]
        name = component.attrib["name"]
        version = component.attrib["version"]
        roots = repositories(group)
        base = "/".join(
            urllib.parse.quote(part, safe="")
            for part in (*group.split("."), name, version)
        )
        for artifact in component.findall("v:artifact", namespace):
            artifact_name = artifact.attrib["name"]
            checksums = artifact.findall("v:sha256", namespace)
            if len(checksums) != 1:
                raise VerificationError(
                    f"{group}:{name}:{version}:{artifact_name}: exactly one SHA-256 is required"
                )
            checksum = checksums[0].attrib.get("value", "")
            origin = checksums[0].attrib.get("origin", "")
            if not SHA256.fullmatch(checksum):
                raise VerificationError(
                    f"{group}:{name}:{version}:{artifact_name}: invalid SHA-256"
                )
            if origin != VERIFIED_ORIGIN and not allow_generated:
                raise VerificationError(
                    f"{group}:{name}:{version}:{artifact_name}: unverified origin {origin!r}"
                )
            label = f"{group}:{name}:{version}:{artifact_name}"
            suffix = f"{base}/{urllib.parse.quote(artifact_name, safe='')}"
            urls = tuple(f"{root_url}/{suffix}" for root_url in roots)
            items.append((urls, checksum, label))
    if not items:
        raise VerificationError("Gradle verification metadata contains no artifacts")
    return items


def verify_online(items, workers: int = 12) -> None:
    # Submitting the whole list makes the executor drain hundreds of
    # queued downloads on exit even after a verification has failed.
    remaining = iter(items)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        pending = {executor.submit(verify_remote, item) for item in itertools.islice(remaining, workers)}
        while pending:
            finished, pending = concurrent.futures.wait(
                pending, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in finished:
                future.result()
            pending.update(
                executor.submit(verify_remote, item) for item in itertools.islice(remaining, len(finished))
            )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("metadata", type=pathlib.Path)
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--allow-generated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        items = parse_metadata(args.metadata, args.allow_generated)
        if args.online:
            verify_online(items)
    except (ET.ParseError, OSError, VerificationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    suffix = " and canonical repositories" if args.online else ""
    print(f"verified {len(items)} Gradle artifacts against checksum policy{suffix}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
