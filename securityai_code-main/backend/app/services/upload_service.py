import os
import shutil
import stat
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Tuple

from fastapi import HTTPException, UploadFile, status

from app.core.config import get_settings

ALLOWED_SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".java",
    ".php",
    ".go",
    ".rb",
    ".cs",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".rs",
    ".kt",
    ".swift",
    ".sql",
    ".sh",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".xml",
    ".txt",
    ".cfg",
    ".ini",
    ".env",
}

ALLOWED_SPECIAL_FILENAMES = {
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "pom.xml",
    "dockerfile",
}

MAX_ZIP_FILES = 2000
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB ZIP bomb cap
DISALLOWED_BINARY_MAGIC = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe")


def _is_allowed_source_filename(filename: str) -> bool:
    lower_name = Path(filename).name.lower()
    ext = Path(filename).suffix.lower()
    return ext in ALLOWED_SOURCE_EXTENSIONS or lower_name in ALLOWED_SPECIAL_FILENAMES


def _validate_safe_text_content(raw_bytes: bytes, filename: str) -> None:
    for magic in DISALLOWED_BINARY_MAGIC:
        if raw_bytes.startswith(magic):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Binary executable content rejected for {filename}.",
            )
    if b"\x00" in raw_bytes[:4096]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Binary/null-byte content rejected for {filename}.",
        )


def validate_zip_member_path(member_name: str, destination_root: Path) -> Path:
    """Resolve a ZIP entry path safely and block traversal or absolute paths (ZIP Slip)."""
    if not member_name or member_name.startswith("/") or member_name.startswith("\\"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsafe absolute path in ZIP archive: {member_name}",
        )
    normalized = member_name.replace("\\", "/")
    posix = PurePosixPath(normalized)
    if posix.is_absolute() or ":" in normalized.split("/")[0]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsafe path in ZIP archive: {member_name}",
        )
    if ".." in posix.parts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Path traversal detected in ZIP archive: {member_name}",
        )

    resolved_root = destination_root.resolve()
    target_path = (resolved_root / Path(*posix.parts)).resolve()
    try:
        target_path.relative_to(resolved_root)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ZIP Slip path escape detected: {member_name}",
        ) from exc
    return target_path


def safe_extract_zip(zip_path: Path, extract_dir: Path) -> int:
    """Safely extract a ZIP archive with symlink, traversal, and ZIP bomb protections."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    extracted_count = 0
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_FILES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"ZIP archive exceeds maximum allowed file count ({MAX_ZIP_FILES}).",
                )

            for info in infos:
                # Reject symbolic links stored in UNIX external attributes
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == stat.S_IFLNK:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Symbolic link rejected in ZIP archive: {info.filename}",
                    )

                target_path = validate_zip_member_path(info.filename, extract_dir)

                if info.is_dir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                total_uncompressed += info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="ZIP archive exceeds uncompressed size limit (ZIP bomb protection).",
                    )

                # Skip disallowed binary artifacts silently or reject executables
                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                    chunk = src.read(65536)
                    if chunk:
                        for magic in DISALLOWED_BINARY_MAGIC:
                            if chunk.startswith(magic):
                                raise HTTPException(
                                    status_code=status.HTTP_400_BAD_REQUEST,
                                    detail=f"Executable binary rejected inside archive: {info.filename}",
                                )
                    while chunk:
                        dst.write(chunk)
                        chunk = src.read(65536)
                extracted_count += 1
    except zipfile.BadZipFile as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is not a valid ZIP archive.",
        ) from exc

    if extracted_count == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded ZIP archive contains no extractable files.",
        )
    return extracted_count


async def save_and_validate_upload(file: UploadFile) -> Tuple[Path, str]:
    """Validate uploaded file size/type and store securely in temporary workspace."""
    settings = get_settings()
    settings.ensure_storage_dirs()

    if not file.filename:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Filename is required.")

    clean_filename = Path(file.filename).name
    ext = Path(clean_filename).suffix.lower()

    if ext != ".zip" and not _is_allowed_source_filename(clean_filename):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file format '{ext or clean_filename}'. Upload a .zip archive or supported source file.",
        )

    max_bytes = settings.UPLOAD_MAX_SIZE_MB * 1024 * 1024
    raw_bytes = await file.read(max_bytes + 1)
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size limit of {settings.UPLOAD_MAX_SIZE_MB} MB.",
        )

    workspace_dir = Path(settings.UPLOAD_TEMP_DIR) / f"upload_{uuid.uuid4().hex}"
    workspace_dir.mkdir(parents=True, exist_ok=True)
    source_dir = workspace_dir / "source"
    source_dir.mkdir(parents=True, exist_ok=True)

    try:
        if ext == ".zip":
            if not raw_bytes.startswith(b"PK"):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid ZIP header signature.",
                )
            archive_path = workspace_dir / clean_filename
            archive_path.write_bytes(raw_bytes)
            safe_extract_zip(archive_path, source_dir)
            archive_path.unlink(missing_ok=True)
        else:
            _validate_safe_text_content(raw_bytes, clean_filename)
            target_file = source_dir / clean_filename
            target_file.write_bytes(raw_bytes)
    except Exception:
        cleanup_workspace(workspace_dir)
        raise

    return workspace_dir, clean_filename


def cleanup_workspace(workspace_dir: Path | str | None) -> None:
    """Remove temporary extracted upload directory safely."""
    if not workspace_dir:
        return
    path = Path(workspace_dir)
    if path.exists() and path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
