"""List running processes with PID, PPID, name and user.

Phase 2 learning experiment for LinuxGuard.
"""

import psutil


def main() -> None:
    print(f"{'PID':>7}  {'PPID':>7}  {'USER':<12}  {'NAME':<20}")
    print("-" * 52)

    for proc in psutil.process_iter(["pid", "ppid", "name", "username"]):
        try:
            info = proc.info
            pid = info["pid"]
            ppid = info["ppid"]
            name = info["name"] or "?"
            user = info["username"] or "?"
            print(f"{pid:>7}  {ppid:>7}  {user:<12}  {name:<20}")
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process exited while we were reading it, or we lack permission.
            continue


if __name__ == "__main__":
    main()
