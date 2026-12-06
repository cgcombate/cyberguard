"""CyberGuard SME - Canary (decoy) file tripwire.

Canary files are harmless decoys placed in the watched folder.  No legitimate
process should ever modify, rename, or delete them, so any such event is
high-confidence evidence of ransomware and fires an immediate alert instead of
waiting for the burst/entropy thresholds.

This module is the single source of truth for:
  - the decoy filenames,
  - detection (:func:`is_canary_file`), and
  - backup exclusion (``backup_agent.py`` imports :func:`is_canary_file`).

Design notes:
  - The names start with ``!``/``~`` so they sort to the top of Explorer and
    look like an important "00" folder artefact.
  - The Office payloads are tiny but valid OOXML zip containers, so the files
    are non-empty and compressed (high entropy) like real documents.
  - Deployment is idempotent: an existing canary whose bytes already match the
    expected payload is left untouched, so restarting the monitor does not
    rewrite files or generate spurious events.
"""

from __future__ import annotations

import hashlib
import io
import os
import zipfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple, Union

PathLike = Union[str, "Path"]

# ---------------------------------------------------------------------------
# Public canary definitions
# ---------------------------------------------------------------------------

CANARY_FILENAMES: Tuple[str, ...] = (
    "!00_cg_canary_payroll.xlsx",
    "!00_cg_canary_credentials.txt",
    "~00_cg_canary_backup_keys.docx",
)

_CANARY_NAMES_LOWER = frozenset(name.lower() for name in CANARY_FILENAMES)

# Substring that identifies a canary even after a rename or encryption
# (e.g. "!00_cg_canary_credentials.txt.locked" or "..._archived.txt").
_CANARY_MARKER = "_cg_canary_"

# First-level folders that must never receive decoys.
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv"})

_CREDENTIALS_TEXT = (
    "CyberGuard canary credential record (decoy)\n"
    "============================================\n"
    "This file is a tripwire. No legitimate process should modify it.\n"
    "service:  payroll-archive\n"
    "username: svc.payroll\n"
    "password: CANARY-DO-NOT-USE-7f3a9c\n"
    "recovery: backup-keys@example.invalid\n"
)

# Ransomware families often skip tiny stub files (< 4 KB) or validate file
# magic before encrypting.  Decoys must therefore look like ordinary office
# documents to both size- and header-based filters.  These targets are
# deliberately above those thresholds while remaining cheap to create.
XLSX_MIN_BYTES = 20 * 1024
DOCX_MIN_BYTES = 72 * 1024
TXT_MIN_BYTES = 20 * 1024


def canonical_path(path: PathLike) -> str:
    """Return the single canonical key used for every canary path.

    Windows comparisons must ignore drive-letter case, separator style and
    relative-vs-absolute spelling, otherwise the same decoy can be recorded
    twice (18 files becoming 36 baseline rows).  ``normcase`` lowercases and
    converts ``/`` to ``\\`` on Windows and is a no-op on POSIX; ``abspath``
    resolves relative inputs against the process working directory.
    """
    return os.path.normcase(os.path.abspath(str(path)))


def is_canary_file(path: PathLike) -> bool:
    """Return True when *path* names one of the canary decoy files.

    Only the basename is compared (case-insensitively), so the answer is the
    same whether the file is in the watch root, a subfolder, or has just been
    renamed/moved by an attacker.
    """
    if path is None:
        return False
    try:
        name = Path(path).name
    except (TypeError, ValueError):
        return False
    return name.lower() in _CANARY_NAMES_LOWER


def is_canary_artifact(name_or_path: PathLike) -> bool:
    """Return True for a decoy or any renamed/encrypted variant of one.

    A decoy is an artifact when it is one of the exact decoy names or when
    its basename still contains the ``cg_canary`` marker (for example after
    ransomware appends ``.locked`` or housekeeping appends ``_archived``).
    """
    if is_canary_file(name_or_path):
        return True
    if name_or_path is None:
        return False
    try:
        name = Path(name_or_path).name.lower()
    except (TypeError, ValueError):
        return False
    return _CANARY_MARKER in name


# ---------------------------------------------------------------------------
# Decoy payloads
# ---------------------------------------------------------------------------

def _deterministic_padding(seed: str, size: int) -> bytes:
    """Return *size* deterministic, poorly compressible bytes.

    Decoy contents must stay byte-for-byte reproducible so deployment remains
    idempotent and the persisted SHA-256 baseline still matches after a
    restart.  A hashed counter stream gives us incompressible padding without
    using randomness.
    """
    if size <= 0:
        return b""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(
            f"{seed}:{counter}".encode("utf-8")).digest())
        counter += 1
    return bytes(out[:size])


def _zip_bytes(parts: Sequence[Tuple[str, Union[str, bytes]]],
               padding: bytes = b"", padding_name: str = "") -> bytes:
    """Build a deterministic in-memory zip archive from (name, content) parts.

    An optional ``padding`` entry is stored uncompressed so the resulting
    OOXML decoy reliably exceeds the size heuristic used by ransomware.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, text)
        if padding:
            info = zipfile.ZipInfo(
                padding_name or "xl/media/canary_padding.bin",
                date_time=(2020, 1, 1, 0, 0, 0),
            )
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, padding)
    return buffer.getvalue()


def _ooxml_payload(kind: str, target_bytes: int = 0) -> bytes:
    """Minimal but valid OOXML container for a decoy .xlsx or .docx file."""
    if kind == "xlsx":
        content_type = (
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet.main+xml"
        )
        part = "xl/workbook.xml"
        body = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/'
            'spreadsheetml/2006/main">'
            '<sheets><sheet name="Payroll" sheetId="1" r:id="rId1" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/'
            '2006/relationships"/></sheets></workbook>'
        )
    else:  # docx
        content_type = (
            "application/vnd.openxmlformats-officedocument."
            "wordprocessingml.document.main+xml"
        )
        part = "word/document.xml"
        body = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/'
            'wordprocessingml/2006/main"><w:body><w:p><w:r>'
            '<w:t>CyberGuard canary - backup key register</w:t>'
            '</w:r></w:p></w:body></w:document>'
        )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
        'content-types">'
        '<Default Extension="rels" ContentType="application/'
        'vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/{part}" ContentType="{content_type}"/>'
        '</Types>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/'
        '2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
        'officeDocument/2006/relationships/officeDocument" '
        f'Target="{part}"/>'
        '</Relationships>'
    )
    parts = [
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        (part, body),
    ]
    if not target_bytes:
        return _zip_bytes(parts)
    padding_name = (f"xl/media/canary_{kind}_padding.bin" if kind == "xlsx"
                    else f"word/media/canary_{kind}_padding.bin")
    padding_size = max(0, int(target_bytes) - 2048)
    blob = b""
    for _attempt in range(4):
        padding = _deterministic_padding(
            f"decoy-padding:{kind}", padding_size)
        blob = _zip_bytes(parts, padding=padding, padding_name=padding_name)
        if len(blob) >= int(target_bytes):
            return blob
        padding_size += int(target_bytes) - len(blob) + 128
    return blob


def _text_payload(target_bytes: int = 0) -> bytes:
    """Structured credential/ledger text, padded to a realistic file size."""
    lines = [_CREDENTIALS_TEXT.rstrip("\n")]
    index = 0
    while True:
        for _ in range(200):
            index += 1
            lines.append(
                "ledger_entry={index:06d} account={acct:04d} "
                "amount={amount:08.2f} reference=CANARY-LEDGER-{token:016x}"
                .format(
                    index=index,
                    acct=index % 9973,
                    amount=(index * 137.25) % 100000,
                    token=(index * 0x9E3779B97F4A7C15) & ((1 << 64) - 1),
                )
            )
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        if not target_bytes or len(payload) >= int(target_bytes):
            return payload


def _canary_content(name: str) -> bytes:
    """Return the deterministic, realistically sized decoy payload."""
    lower = name.lower()
    if lower.endswith(".txt"):
        return _text_payload(TXT_MIN_BYTES)
    if lower.endswith(".xlsx"):
        return _ooxml_payload("xlsx", XLSX_MIN_BYTES)
    return _ooxml_payload("docx", DOCX_MIN_BYTES)


# ---------------------------------------------------------------------------
# SHA-256 baseline
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: PathLike, chunk_size: int = 65536) -> str:
    """Streaming SHA-256 hex digest of a file on disk."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def expected_sha256(name: str) -> str:
    """Return the SHA-256 of the deterministic payload for *name*."""
    return sha256_bytes(_canary_content(name))


# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

def _immediate_subfolders(root: Path) -> List[Path]:
    try:
        children = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return []
    return [child for child in children
            if child.is_dir() and child.name not in _SKIP_DIRS]


def deploy_canaries(watch_root: PathLike,
                    include_subfolders: bool = True) -> List[Path]:
    """Create the decoy canary files under *watch_root*.

    Files are written into the watch root and, when *include_subfolders* is
    true, into each immediate first-level subfolder (skipping ``.git``,
    ``__pycache__`` and ``.venv``).  Existing canaries whose bytes already
    match the expected payload are left untouched, making the call idempotent.

    Returns the list of canary paths that are present (created or already
    correct).  Failures on individual files are skipped, never raised.
    """
    root = Path(watch_root)
    deployed: List[Path] = []
    if not root.is_dir():
        return deployed

    directories = [root]
    if include_subfolders:
        directories.extend(_immediate_subfolders(root))

    for directory in directories:
        for name in CANARY_FILENAMES:
            target = directory / name
            payload = _canary_content(name)
            try:
                if target.is_file():
                    try:
                        if target.read_bytes() == payload:
                            deployed.append(target)
                            continue
                    except OSError:
                        # Could not read it (locked); rewrite below.
                        pass
                with open(target, "wb") as handle:
                    handle.write(payload)
                deployed.append(target)
            except OSError:
                continue
    return deployed


def _cleanup_tripped_decoys(root: Path, include_subfolders: bool = True) -> None:
    """Remove renamed/encrypted canary artifacts so re-arm starts clean."""
    directories = [root]
    if include_subfolders:
        directories.extend(_immediate_subfolders(root))
    for directory in directories:
        try:
            children = list(directory.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_file():
                continue
            name = child.name.lower()
            canonical = name in _CANARY_NAMES_LOWER
            if canonical:
                continue
            if _CANARY_MARKER in name:
                try:
                    child.unlink()
                except OSError:
                    pass


def rearm_canaries(watch_root: PathLike, db_path=None,
                   include_subfolders: bool = True) -> Dict[str, str]:
    """Prune old baselines/artifacts and deploy a fresh set of decoys."""
    return rearm_canaries_many(
        [watch_root], db_path=db_path,
        include_subfolders=include_subfolders)


def rearm_canaries_many(watch_roots: Sequence[PathLike], db_path=None,
                        include_subfolders: bool = True) -> Dict[str, str]:
    """Re-arm decoys across every watched root sharing one baseline table.

    Baselines are cleared exactly once, so re-arming multiple roots does not
    wipe the decoys already planted in earlier roots.  Every deployed decoy
    ends up in the returned/``canary_baselines`` map, which is what the
    monitor's self-trip suppression uses.
    """
    roots = [Path(root) for root in (watch_roots or [])]
    for root in roots:
        root.mkdir(parents=True, exist_ok=True)
    if db_path is not None:
        try:
            import state_store  # noqa: WPS433
            state_store.clear_canary_baselines(db_path)
        except Exception:
            pass
    baselines: Dict[str, str] = {}
    for root in roots:
        _cleanup_tripped_decoys(root, include_subfolders=include_subfolders)
        baselines.update(deploy_canaries_with_baselines(
            root, include_subfolders=include_subfolders))
    if db_path is not None:
        try:
            import state_store  # noqa: WPS433
            for path, digest in baselines.items():
                state_store.upsert_canary_baseline(db_path, path, digest)
        except Exception:
            pass
    return baselines


def deploy_canaries_with_baselines(
        watch_root: PathLike,
        include_subfolders: bool = True) -> Dict[str, str]:
    """Deploy decoys and return ``{absolute_path: sha256}`` for each one.

    This is the single call the monitor uses so the file and its SHA-256
    baseline are captured together.  A file that cannot be hashed is omitted
    rather than raising; the caller can still arm the remaining decoys.
    """
    deployed = deploy_canaries(watch_root, include_subfolders=include_subfolders)
    baselines: Dict[str, str] = {}
    for path in deployed:
        try:
            baselines[canonical_path(path)] = sha256_file(path)
        except OSError:
            continue
    return baselines


def deploy_canaries_many(watch_roots: Sequence[PathLike],
                         include_subfolders: bool = True,
                         db_path=None) -> Dict[str, str]:
    """Deploy decoys across many roots without clearing existing baselines.

    Used when a folder is newly added: the other roots keep their already
    armed decoys and only the new root receives fresh files/baselines.
    """
    baselines: Dict[str, str] = {}
    for root in watch_roots or []:
        try:
            Path(root).mkdir(parents=True, exist_ok=True)
        except OSError:
            continue
        baselines.update(deploy_canaries_with_baselines(
            root, include_subfolders=include_subfolders))
    if db_path is not None and baselines:
        try:
            import state_store  # noqa: WPS433
            for path, digest in baselines.items():
                state_store.upsert_canary_baseline(db_path, path, digest)
        except Exception:
            pass
    return baselines
