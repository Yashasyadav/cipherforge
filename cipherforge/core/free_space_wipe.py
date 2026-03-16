import os
import shutil
import subprocess

from cipherforge.utils.logger import OperationLogger


class FreeSpaceWiper:
    def __init__(self, logger: OperationLogger):
        self.logger = logger

    def wipe(self, path: str) -> None:
        self.logger.log("--- Starting Free Space Sanitization ---")
        if os.name == "nt":
            drive = os.path.splitdrive(path)[0] or os.getcwd().split("\\")[0]
            self.logger.log(f"Targeting drive {drive} for free space wipe.")

            if shutil.which("sdelete"):
                proc = subprocess.Popen(
                    ["sdelete", "-z", drive],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                for line in proc.stdout or []:
                    self.logger.log(f"  [SDelete] {line.strip()}")
                proc.wait()
            else:
                self.logger.log("SDelete not found in PATH, skipping optional pass.", is_error=True)

            proc = subprocess.Popen(
                ["cipher", f"/w:{drive}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            for line in proc.stdout or []:
                self.logger.log(f"  [Cipher] {line.strip()}")
            proc.wait()
            return

        mount_point = path if os.path.ismount(path) else os.path.dirname(path) or path
        tmp_file = os.path.join(mount_point, "cipherforge_temp_wipe.tmp")
        self.logger.log(f"Creating temporary wipe file on {mount_point}...")
        try:
            proc = subprocess.Popen(["dd", "if=/dev/zero", f"of={tmp_file}", "bs=1M"], stderr=subprocess.PIPE, text=True)
            while proc.poll() is None:
                line = proc.stderr.readline() if proc.stderr else ""
                if line:
                    self.logger.log(f"  [dd] {line.strip()}")
        except FileNotFoundError:
            self.logger.log("`dd` command not found. Cannot wipe free space.", is_error=True)
        except Exception as exc:
            self.logger.log(f"Error during free-space wiping: {exc}", is_error=True)
        finally:
            if os.path.exists(tmp_file):
                os.remove(tmp_file)
                self.logger.log("Temporary wipe file removed.")
