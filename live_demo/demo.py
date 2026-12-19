# Live demo: three ways to recover deleted files from an NTFS disk.
#
# Start:  double-click START_DEMO.bat, or run "python3 demo.py" in Kali.
# Also:   python3 demo.py run        all steps without pauses
#         python3 demo.py carving    one step alone (use any step name)
#         python3 demo.py check      is everything installed?
#         python3 demo.py reset      delete what the demo created
import sys
import time

import recover
import workspace
from disk import build_disk, check_obstacle
from recover import DemoError
from workspace import sha256


# ----- The six steps -----

def build(own_file=None):
    print("We create a new disk, put files on it, and delete them in different ways.")
    files = workspace.load_test_files()
    if own_file:
        path, obstacle = own_file
        files.append(workspace.load_own_file(path, obstacle, files))

    workspace.reset()
    work = workspace.WORK
    work.mkdir()
    (work / "created_by_demo").touch()
    build_disk(work / "disk.img", work / "mount", files)
    workspace.save_files(files)
    (work / "disk.sha256").write_text(sha256((work / "disk.img").read_bytes()))

    for file in files:
        if file["obstacle"] != "not_deleted":
            print(f"  deleted  {file['name']:<28} {workspace.OBSTACLES[file['obstacle']]}")


def verify():
    print("We check on the disk that every obstacle really happened.")
    workspace.check_evidence()
    failed = 0
    for file in workspace.load_files():
        if file["obstacle"] == "not_deleted":
            continue
        ok, explanation = check_obstacle(workspace.WORK / "disk.img", file)
        if ok:
            print(f"  OK       {file['name']:<28} {explanation}")
        else:
            print(f"  FAILED   {file['name']:<28} {explanation}")
            failed += 1
    if failed:
        raise DemoError("An obstacle did not happen. Run the demo again.")
    (workspace.WORK / "verified").touch()


def metadata():
    print("Sleuth Kit reads the deleted MFT records. Names are kept.")
    folder = new_folder("metadata")
    recover.metadata_recovery(workspace.WORK / "disk.img", folder)
    print_files(folder)


def carving():
    print("PhotoRec searches the whole disk for file signatures. Names are lost.")
    folder = new_folder("carving")
    recover.carving_recovery(workspace.WORK / "disk.img", folder)
    print_files(folder)


def hybrid():
    print("We use metadata first, then carving, and keep only valid files.")
    folder = new_folder("hybrid")
    recover.hybrid_recovery(workspace.WORK / "disk.img", folder)


def results():
    print("We compare the recovered files with the originals, using SHA-256.")
    digest = workspace.check_evidence()
    for needed in ("verified", "metadata", "carving", "hybrid"):
        if not (workspace.WORK / needed).exists():
            raise DemoError(f"First run all steps. Missing: {needed}")
    print_table(workspace.load_files())
    workspace.copy_to_output()
    print(f"\nThe disk did not change. SHA-256: {digest}")
    print(f"Recovered files: {workspace.OUTPUT}")


STEPS = {"build": build, "verify": verify, "metadata": metadata,
         "carving": carving, "hybrid": hybrid, "results": results}


# ----- Helpers for the steps -----

def new_folder(method):
    """Create an empty folder for the files of one method."""
    workspace.check_evidence()
    folder = workspace.WORK / method
    folder.mkdir(exist_ok=True)
    for old_file in folder.iterdir():
        old_file.unlink()
    return folder


def print_files(folder):
    for file in sorted(folder.iterdir()):
        print(f"  found    {file.name:<28} {file.stat().st_size} bytes")


def print_table(files):
    """Recovered = same SHA-256 as the original. Junk = matches no original."""
    deleted = [file for file in files if file["obstacle"] != "not_deleted"]
    originals = [sha256(file["data"]) for file in files]

    # One table column for each method
    columns = []
    for method in ("metadata", "carving", "hybrid"):
        hashes = [sha256(file.read_bytes()) for file in (workspace.WORK / method).iterdir()]
        answers = ["yes" if sha256(file["data"]) in hashes else "-" for file in deleted]
        junk = [h for h in hashes if h not in originals]
        total = f"{answers.count('yes')}/{len(deleted)}"
        columns.append(answers + [total, len(junk)])

    labels = [(file["name"], file["obstacle"]) for file in deleted]
    labels += [("RECOVERED", ""), ("JUNK FILES", "")]

    print(f"\n{'File':<28} {'Obstacle':<13} {'Metadata':<9} {'Carving':<9} Hybrid")
    print("-" * 70)
    for (name, obstacle), a, b, c in zip(labels, *columns):
        print(f"{name:<28} {obstacle:<13} {a:<9} {b:<9} {c}")


# ----- Running -----

def run_step(name, own_file=None):
    print(f"\n=== {list(STEPS).index(name) + 1}. {name.upper()} ===")
    recover.shown_tools.clear()
    if name == "build":
        build(own_file)
    else:
        STEPS[name]()


def run_all(pause, own_file=None):
    seconds = 0
    for name in STEPS:
        start = time.time()
        run_step(name, own_file)
        seconds += time.time() - start
        if pause and name != "results":
            input("\nPress Enter for the next step...")
    print(f"Computing time: {seconds:.1f} seconds")


def ask_own_file():
    path = input("Drag a jpg, png, pdf or txt file here and press Enter: ")
    names = list(workspace.OBSTACLES)
    is_text = path.strip().strip("'\"").lower().endswith(".txt")
    for number, name in enumerate(names, 1):
        note = ""
        if name == "wiped" or (name == "mft_reused" and is_text):
            note = "   <- no method can recover this"
        print(f"  {number}  {name}: {workspace.OBSTACLES[name]}{note}")
    answer = input("Choose an obstacle: ").strip()
    if answer not in ("1", "2", "3", "4", "5"):
        raise DemoError("Please type a number from 1 to 5.")
    return path, names[int(answer) - 1]


def menu():
    while True:
        print("\n1  Run the demo\n2  Run the demo with my own file\n3  Reset\n4  Exit")
        answer = input("Choose: ").strip()
        try:
            if answer == "1":
                run_all(pause=True)
            elif answer == "2":
                run_all(pause=True, own_file=ask_own_file())
            elif answer == "3":
                workspace.reset()
                print("Everything the demo created is deleted.")
            elif answer == "4":
                return
        except (DemoError, OSError) as error:
            print(f"\nSTOPPED: {error}")


def main():
    """Return 0 if everything worked and 1 if not."""
    command = sys.argv[1] if len(sys.argv) > 1 else "menu"
    try:
        workspace.check_setup()
        if command == "menu":
            menu()
        elif command == "run":
            run_all(pause=False)
        elif command == "check":
            print("Everything is installed.")
        elif command == "reset":
            workspace.reset()
            print("Everything the demo created is deleted.")
        elif command in STEPS:
            run_step(command)
        else:
            raise DemoError(f"Unknown command: {command}. Use run, check, reset, "
                            f"or a step: {', '.join(STEPS)}")
        return 0
    except (DemoError, OSError) as error:
        print(f"\nSTOPPED: {error}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nStopped by the user.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
