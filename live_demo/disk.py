# Builds the evidence disk and checks that every obstacle really happened.
#
# A file is a dictionary: name, data, obstacle, and (after building) record.
import os

from recover import DemoError, get_clusters, list_deleted, read_file, run

DISK_SIZE = 96 * 1024 * 1024
PIECE = 16 * 1024                    # size of the pieces of fragmented files
SIGNATURES = (b"\xff\xd8\xff", b"\x89PNG", b"%PDF")      # jpg, png, pdf


# ----- Building -----

def build_disk(image, mount, files):
    """Create a new empty NTFS disk, write the files, then delete them."""
    with open(image, "xb") as disk:            # "x": the file must not exist yet
        disk.truncate(DISK_SIZE)               # filled with zeros
    run("mkfs.ntfs", "-F", "-Q", "-c", 4096, image)
    mount.mkdir()
    # We mount twice, like unplugging a USB stick. After mounting, Linux looks for
    # a free MFT record from the beginning, so deleted records are reused first.
    use_disk(image, mount, write_files, files)
    use_disk(image, mount, delete_files, files)
    image.chmod(0o444)                         # read-only from now on


def use_disk(image, mount, action, files):
    """Mount the disk, do one action, and always unmount it."""
    run("ntfs-3g", image, mount)
    try:
        action(mount, files)
    finally:
        run("fusermount3", "-u", mount)


def write(path, data, mode="wb"):
    """Write data and send it to the disk immediately."""
    with open(path, mode) as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def write_files(mount, files):
    fragmented = []
    for file in files:
        if file["obstacle"] == "fragmented":
            fragmented.append(file)
        else:
            write(mount / file["name"], file["data"]) #write normally if the obstacle is not (fragmented)
            #mount = /home/user/mount
            #file["name"] = "photo.png"
            #result = /home/user/mount/photo.png (path joining)

    # Nearly fill the disk. Without much free space, Linux must use separate pieces.
    needed = 1024 * 1024 #amount of free space needed for fragmented files 1MiB
    for file in fragmented:
        needed += len(file["data"]) + 4096 #4096 extra space
    disk = os.statvfs(mount) #file system stat
    write(mount / "filler.bin", bytes(disk.f_bavail  * disk.f_frsize - needed)) #occupy the free space
                                            
    # Write the fragmented files in turns: a piece of A, a piece of B, a piece of A...
    longest = max(len(file["data"]) for file in fragmented)
    for start in range(0, longest, PIECE): #piece is 16 so it will be 0,16,32,48....
        for file in fragmented:
            piece = file["data"][start:start + PIECE]
            if piece:
                write(mount / file["name"], piece, "ab")       # "a": add to the end(append), b (binary mode)

    for file in files:
        file["record"] = os.stat(mount / file["name"]).st_ino  # MFT record number (metadata)


def delete_files(mount, files):
    # mft_reused: delete, then create one tiny file for each free record. A tiny
    # file is stored inside its record, so it does not overwrite the old data.
    reused = [file for file in files if file["obstacle"] == "mft_reused"] #list comprehension
    for file in reused:
        os.remove(mount / file["name"]) #availabel for reuse
    for number in range(len(reused)):
        write(mount / f"note_{number}.txt", b"small note") #we did that to reuse the MFT records

    # The other files are deleted after that, so their records are not reused.
    for file in files:
        if file["obstacle"] == "wiped":
            write(mount / file["name"], os.urandom(len(file["data"])), "r+b") #urandom generates n random bytes(overwriting)
        if file["obstacle"] not in ("mft_reused", "not_deleted"):
            os.remove(mount / file["name"])


# ----- Checking the obstacles -----

def check_obstacle(image, file):
    """Return (True or False, explanation)."""
    if file["obstacle"] == "mft_reused":
        return check_reused(image, file) #the original MFT record expected to belong to another file

    # All other obstacles need the deleted record.
    address = None
    for deleted_address, name in list_deleted(image):
        if name == file["name"] and deleted_address.startswith(f"{file['record']}-"):
            address = deleted_address
    if address is None:
        return False, "the deleted record is missing"

    original = file["data"]
    data = read_file(image, address)
    if len(data) != len(original):
        return False, f"read {len(data)} bytes instead of {len(original)}"

    if file["obstacle"] == "wiped":
        if data == original or original in image.read_bytes():
            return False, "the original content still exists"
        return True, f"all {len(data)} bytes were overwritten"

    if data != original:
        return False, "the content changed"

    pieces = count_pieces(get_clusters(image, address))
    if file["obstacle"] == "control":
        return pieces == 1, f"record exists, pieces of data: {pieces}"
    if file["obstacle"] == "fragmented":
        return pieces > 1, f"pieces of data: {pieces}"
    if file["obstacle"] == "no_signature":
        if data.startswith(SIGNATURES):
            return False, "the file has a signature"
        return True, "the file has no signature"
    raise DemoError(f"Unknown obstacle: {file['obstacle']}")


def check_reused(image, file):
    """The file's old MFT record must now belong to another existing file."""
    record = run("istat", image, file["record"]).decode(errors="replace") #istat examines MFT record
    if "Not Allocated File" in record:
        return False, "the record was not reused"
    if f"Name: {file['name']}\n" in record:
        return False, "the record still belongs to this file"
    if file["data"] not in image.read_bytes():
        return False, "the old data was damaged" #overwritten
    return True, f"record {file['record']} now belongs to another file"


def count_pieces(clusters):
    """Count a new piece each time the cluster numbers jump."""
    pieces = 1
    for previous, current in zip(clusters, clusters[1:]): #pairs clusters with clusters[1:]
        if current != previous + 1:
            pieces += 1
    return pieces
