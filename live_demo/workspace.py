# The helper file: folders, test files, setup check, the professor's file, reset.
import hashlib #Calculates SHA-256 hashes
import importlib.util #Checks whether Python libraries are installed
import json
import re
import shutil #copies and remove directories and files
from pathlib import Path

from recover import DemoError, is_valid, run

HERE = Path(__file__).resolve().parent #__file__ is the current python file
DATASET = HERE.parent / "dataset"             # we only read this folder
WORK = Path.home() / "forensics_live_demo"    # inside Kali, because it is fast
OUTPUT = HERE / "output"                      # copy that opens in Windows

# Reset deletes only these names inside WORK.
WORK_ITEMS = ["disk.img", "disk.sha256", "mount", "files.json", "originals",
              "verified", "metadata", "carving", "hybrid", "created_by_demo"]

OBSTACLES = {
    "control": "plain delete",
    "mft_reused": "its MFT record is used by another file",
    "fragmented": "stored in many pieces",
    "no_signature": "text file without a signature",
    "wiped": "overwritten before deleting",
}

TEST_FILES = {
    "train_freight_sunset.jpg": "not_deleted",
    "caesar_cipher_notes.pdf": "not_deleted",
    "encryption_diagram.png": "not_deleted",
    "feistel_network.pdf": "control",
    "hill_cipher_slide.jpg": "control",
    "aes_worksheet.pdf": "mft_reused",
    "black_cat.png": "mft_reused",
    "psut_campus.png": "fragmented",
    "vernam_cipher.pdf": "fragmented",
    "case_notes.txt": "no_signature",
    "hill_cipher_worksheet.pdf": "wiped",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_setup():
    """Stop with the solution if a tool or a library is missing."""
    missing = []
    for tool in ("fls", "icat", "istat", "photorec", "mkfs.ntfs", "ntfs-3g", "fusermount3"):
        if not shutil.which(tool):
            missing.append(tool)
    for library in ("PIL", "pypdf"):
        if not importlib.util.find_spec(library):
            missing.append(library)
    if missing:
        raise DemoError(f"Missing in Kali: {', '.join(missing)}. Install with:\n"
                        "sudo apt update && sudo apt install -y sleuthkit testdisk "
                        "ntfs-3g fuse3 python3-pil python3-pypdf")
    if not DATASET.is_dir():
        raise DemoError(f"The dataset folder is missing: {DATASET}")


# ----- Files -----

def load_test_files():
    files = []
    for name, obstacle in TEST_FILES.items():
        if name == "case_notes.txt":
            data = b"Case 2026-12 interview notes, suspect timeline\n" * 300
        else:
            data = (DATASET / name).read_bytes()
        files.append({"name": name, "data": data, "obstacle": obstacle})
    return files


def load_own_file(text, obstacle, files):
    """Read custom file. The original is never changed."""
    text = text.strip().strip("'\"")
    if text[1:2] == ":":                      # C:\folder\a.jpg -> /mnt/c/folder/a.jpg
        text = f"/mnt/{text[0].lower()}" + text[2:].replace("\\", "/")
    path = Path(text)
    if not path.is_file():
        raise DemoError(f"File not found: {path}")

    kind = path.suffix.lower()
    size = path.stat().st_size #size in bytes
    signatures = {".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff", ".png": b"\x89PNG",
                  ".pdf": b"%PDF", ".txt": b""}
    if kind not in signatures:
        raise DemoError("Unsupported file type. Use jpg, png, pdf or txt.")
    if size < 4096:
        raise DemoError("The file is too small. It needs at least 4 KB.")
    if obstacle == "fragmented" and size < 32 * 1024:
        raise DemoError("The file is too small to fragment. It needs at least 32 KB.")
    if size > 20 * 1024 * 1024:
        raise DemoError("The file is too large. The limit is 20 MB.")
    if obstacle == "no_signature" and kind != ".txt":
        raise DemoError("The obstacle no_signature needs a txt file.")

    data = path.read_bytes()
    if not data.startswith(signatures[kind]):
        raise DemoError(f"This is not a real {kind} file.")
    for file in files:
        if file["data"] == data:
            raise DemoError("This file is already on the demo disk. Choose another one.")
    if not is_valid(path.name, data):
        print("NOTE: our hybrid method will probably drop this file, because it does\n"
              "      not pass our strict check even before it is deleted.")
    if kind == ".txt" and obstacle == "mft_reused":
        print("NOTE: no method can recover a txt file with a reused MFT record.")
    name = "my_" + re.sub(r"[^\w-]", "_", path.stem)[:60] + kind
    return {"name": name, "data": data, "obstacle": obstacle}


def save_files(files):
    """Save the originals and their details. The recovery methods never read them."""
    (WORK / "originals").mkdir()
    details = []
    for file in files:
        (WORK / "originals" / file["name"]).write_bytes(file["data"])
        details.append({"name": file["name"], "obstacle": file["obstacle"],
                        "record": file["record"]})
    (WORK / "files.json").write_text(json.dumps(details, indent=2))


def load_files():
    files = json.loads((WORK / "files.json").read_text())
    for file in files:
        file["data"] = (WORK / "originals" / file["name"]).read_bytes()
    return files


def check_evidence():
    """Stop if the disk image has changed since it was built."""
    if not (WORK / "disk.sha256").is_file():
        raise DemoError("There is no demo disk yet. Build it first.")
    digest = sha256((WORK / "disk.img").read_bytes())
    if digest != (WORK / "disk.sha256").read_text():
        raise DemoError("The disk image CHANGED. Do not trust the results.")
    return digest


# ----- Output and reset -----

def copy_to_output():
    """Copy the recovered files to Windows, and remember which files we copied."""
    reset_output()
    copied = []
    for method in ("metadata", "carving", "hybrid"):
        (OUTPUT / method).mkdir(parents=True, exist_ok=True)
        for file in (WORK / method).iterdir():
            shutil.copyfile(file, OUTPUT / method / file.name)
            copied.append(f"{method}/{file.name}")
    (OUTPUT / "copied_files.txt").write_text("\n".join(copied), encoding="utf-8")


def reset():
    """Delete only what the demo created."""
    if (WORK / "mount").is_mount():           # left over from an interrupted run
        run("fusermount3", "-u", WORK / "mount")
    if WORK.exists():
        if not (WORK / "created_by_demo").exists():
            raise DemoError(f"{WORK} was not created by this demo, so we do not touch it.")
        for name in WORK_ITEMS:
            if (WORK / name).is_dir():
                shutil.rmtree(WORK / name)
            else:
                (WORK / name).unlink(missing_ok=True)
        delete_if_empty(WORK)
    reset_output()


def reset_output():
    copied = OUTPUT / "copied_files.txt"
    if not copied.exists():
        return
    for name in copied.read_text(encoding="utf-8").splitlines():
        try:
            (OUTPUT / name).unlink(missing_ok=True)
        except PermissionError:
            raise DemoError(f"Please close {name} in Windows, then try again.")
    copied.unlink()
    for method in ("metadata", "carving", "hybrid"):
        delete_if_empty(OUTPUT / method)
    delete_if_empty(OUTPUT)


def delete_if_empty(folder):
    if folder.is_dir() and not list(folder.iterdir()):
        folder.rmdir()
