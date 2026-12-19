# The three recovery methods. They see only the disk image, never the originals.
#
# Tools:  fls       lists deleted files     (Sleuth Kit)
#         istat     shows one MFT record    (Sleuth Kit)
#         icat      copies a file out       (Sleuth Kit)
#         photorec  finds file signatures   (PhotoRec)
import io
import re
import subprocess
import tempfile
import zlib
from pathlib import Path


class DemoError(Exception):
    """A problem that we explain to the user in one sentence."""


shown_tools = []      # each step prints one example command per tool


def run(*command, folder=None): #executing external forensic tools
    """Run a tool and return its output. Stop the demo if the tool fails."""
    command = [str(part) for part in command]
    if command[0] not in shown_tools: #command[0] is the executable name
        shown_tools.append(command[0])
        print("  $", " ".join(command))
    result = subprocess.run(command, cwd=folder, stdin=subprocess.DEVNULL, capture_output=True)
    if result.returncode != 0:
        raise DemoError(f"{command[0]} failed: {result.stderr.decode(errors='replace')}") #stderr (error messages)
    return result.stdout #normal output as bytes


# ----- Reading the disk with the Sleuth Kit -----

def list_deleted(image):
    """Return (address, name) of each deleted file. Example: 67-128-2, notes.pdf"""
    deleted = []
    for line in run("fls", "-r", "-d", image).decode(errors="replace").splitlines():
        match = re.search(r"(\d+-128-\d+):\s*([^:]+)$", line)    # 128 = file data
        if match:
            deleted.append((match[1], Path(match[2]).name))
    return deleted


def read_file(image, address):
    """Read a deleted file. icat joins the pieces of a fragmented file."""
    return run("icat", image, address)


def get_clusters(image, address):
    """Return the cluster numbers where the file's data is stored."""
    record, data_type, number = address.split("-") #ex 67-128-2
    clusters = [] #contain the cluster number
    inside_data = False
    for line in run("istat", image, record).decode(errors="replace").splitlines():
        if line.startswith("Type:"):
            inside_data = f"({data_type}-{number})" in line
        elif inside_data:
            clusters += [int(word) for word in line.split()]
    return clusters


# ----- Method 1: metadata -----

def metadata_recovery(image, folder):
    """Copy every file that a deleted MFT record points to."""
    for address, name in list_deleted(image):
        (folder / name).write_bytes(read_file(image, address))


# ----- Method 2: carving -----

def carving_recovery(image, folder, space="wholespace"): #wholespace means the entire image
    """PhotoRec searches the whole disk, or only its "freespace"."""
    options = ("partition_none,fileopt,everything,disable,"
               f"jpg,enable,png,enable,pdf,enable,txt,enable,{space},search")
    with tempfile.TemporaryDirectory() as temp:
        run("photorec", "/d", f"{temp}/", "/cmd", image, options, folder=temp)
        if not list(Path(temp).rglob("report.xml")):
            raise DemoError("PhotoRec did not write its report, so it did not scan the disk.")
        for file in Path(temp).rglob("*"):
            if file.suffix in (".jpg", ".png", ".pdf",".txt"):
                (folder / file.name).write_bytes(file.read_bytes())


# ----- Method 3: hybrid (our contribution) -----

def hybrid_recovery(image, folder):
    """Metadata first, then carving of free space. Keep only valid files."""
    # Carve the free space. PhotoRec names a file after its first sector: f0135520.pdf
    carved = {}
    with tempfile.TemporaryDirectory() as temp:
        carving_recovery(image, Path(temp), "freespace")
        for file in sorted(Path(temp).glob("f*")):#searches for file whose name start with f
            sector = int(re.match(r"f(\d+)", file.name)[1])
            carved[sector] = (file.name, file.read_bytes())

    candidates = []       # (name, data, where it came from)

    # A. Files with an MFT record: use the metadata copy, or else the carved copy.
    for address, name in list_deleted(image):
        data = read_file(image, address)
        source = "from metadata"
        clusters = get_clusters(image, address)
        if clusters:
            first_sector = clusters[0] * 8            # 1 cluster = 8 sectors
            carved_copy = carved.pop(first_sector, None)
            if carved_copy and not is_valid(name, data):
                data = carved_copy[1]
                source = "from carving, name from metadata"
        candidates.append((name, data, source))

    # B. Carved files without an MFT record.
    for name, data in carved.values():
        candidates.append((name, data, "from carving, record lost"))

    # C. Save only valid files, and each content only once.
    saved = []
    for name, data, source in candidates:
        if not is_valid(name, data):
            print(f"  dropped  {name:<28} not a valid file")
        elif data not in saved:
            saved.append(data)
            (folder / name).write_bytes(data)
            print(f"  kept     {name:<28} {source}")


# ----- Is a file intact? We look only at the file itself -----

def is_valid(name, data):
    checks = {".png": valid_png, ".jpg": valid_jpg, ".jpeg": valid_jpg,
              ".pdf": valid_pdf, ".txt": valid_txt}
    try:
        return checks[Path(name).suffix.lower()](data)
    except Exception:         # the file is so broken that it cannot be opened
        return False


def valid_png(data):
    """A PNG is a list of chunks. Each chunk has a checksum (CRC) that must match."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    position = 8
    while position < len(data):
        length = int.from_bytes(data[position:position + 4], "big")
        chunk = data[position + 4:position + 8 + length]
        checksum = data[position + 8 + length:position + 12 + length]
        if zlib.crc32(chunk).to_bytes(4, "big") != checksum:
            return False
        if chunk.startswith(b"IEND"):      # the last chunk
            return True
        position += 12 + length
    return False


def valid_jpg(data):
    """Correct start and end, and the whole picture can be opened."""
    from PIL import Image
    Image.open(io.BytesIO(data)).load()
    return data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")


def valid_pdf(data):
    """Correct start and end, and every page can be read."""
    from pypdf import PdfReader
    for page in PdfReader(io.BytesIO(data), strict=True).pages:
        page.extract_text()
    return data.startswith(b"%PDF") and b"%%EOF" in data[-2048:]


def valid_txt(data):
    """Normal text without binary bytes."""
    return b"\x00" not in data and len(data.decode("utf-8")) > 0
