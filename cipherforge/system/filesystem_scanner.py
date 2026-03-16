import os
from typing import Any, Dict, List


def list_files(path: str) -> Dict[str, Any]:
    _validate_directory(path)
    files = []
    with os.scandir(path) as entries:
        for entry in sorted(entries, key=lambda item: item.name.lower()):
            if entry.is_file():
                files.append(
                    {
                        "name": entry.name,
                        "path": entry.path,
                        "size": entry.stat().st_size,
                    }
                )
    return {"path": path, "files": files}


def list_folders(path: str) -> Dict[str, Any]:
    _validate_directory(path)
    folders = []
    with os.scandir(path) as entries:
        for entry in sorted(entries, key=lambda item: item.name.lower()):
            if entry.is_dir():
                folders.append(
                    {
                        "name": entry.name,
                        "path": entry.path,
                    }
                )
    return {"path": path, "folders": folders}


def scan_directory(path: str) -> Dict[str, Any]:
    _validate_directory(path)
    folder_result = list_folders(path)
    file_result = list_files(path)
    return {
        "path": path,
        "folders": [folder["name"] for folder in folder_result["folders"]],
        "files": [file_entry["name"] for file_entry in file_result["files"]],
        "folder_details": folder_result["folders"],
        "file_details": file_result["files"],
    }


def _validate_directory(path: str) -> None:
    if not path:
        raise ValueError("A directory path is required.")
    if not os.path.exists(path):
        raise FileNotFoundError(f"Path does not exist: {path}")
    if not os.path.isdir(path):
        raise NotADirectoryError(f"Path is not a directory: {path}")


# Compatibility wrappers for existing code paths.
def list_directory(path: str) -> Dict[str, Any]:
    result = scan_directory(path)
    return {
        "path": result["path"],
        "directories": result["folder_details"],
        "files": result["file_details"],
    }


def build_tree(path: str, depth: int = 2) -> Dict[str, Any]:
    _validate_directory(path)
    node: Dict[str, Any] = {
        "name": os.path.basename(path) or path,
        "path": path,
        "type": "directory",
        "children": [],
    }
    if depth <= 0:
        return node

    try:
        with os.scandir(path) as entries:
            for entry in sorted(entries, key=lambda item: (not item.is_dir(), item.name.lower())):
                if entry.is_dir():
                    node["children"].append(build_tree(entry.path, depth - 1))
                else:
                    node["children"].append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "type": "file",
                            "size": entry.stat().st_size,
                        }
                    )
    except OSError:
        node["children"].append({"name": "ACCESS_DENIED", "path": path, "type": "error"})

    return node
