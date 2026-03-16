import logging
import os
from datetime import datetime
from typing import Callable, Optional


LOG_DIR = os.path.join(os.getcwd(), "logs")
LOG_FILE = os.path.join(LOG_DIR, "cipherforge.log")
os.makedirs(LOG_DIR, exist_ok=True)


def _build_logger() -> logging.Logger:
    logger = logging.getLogger("cipherforge")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


class CipherForgeLogger:
    def __init__(self, callback: Optional[Callable[[str, bool], None]] = None):
        self.callback = callback
        self.logger = _build_logger()

    def _emit(self, level: str, message: str, operation_type: str = "GENERAL", target: str = "-", result: str = "OK") -> None:
        timestamp = datetime.utcnow().isoformat()
        entry = f"timestamp={timestamp} | level={level} | operation_type={operation_type} | target={target} | result={result} | message={message}"

        if level == "ERROR":
            self.logger.error(entry)
        elif level == "WARNING":
            self.logger.warning(entry)
        else:
            self.logger.info(entry)

        if self.callback:
            self.callback(message, level == "ERROR")

    def log_info(self, message: str, operation_type: str = "INFO", target: str = "-", result: str = "SUCCESS") -> None:
        self._emit("INFO", message, operation_type=operation_type, target=target, result=result)

    def log_warning(self, message: str, operation_type: str = "WARNING", target: str = "-", result: str = "WARNING") -> None:
        self._emit("WARNING", message, operation_type=operation_type, target=target, result=result)

    def log_error(self, message: str, operation_type: str = "ERROR", target: str = "-", result: str = "FAILED") -> None:
        self._emit("ERROR", message, operation_type=operation_type, target=target, result=result)

    def log_operation(self, operation_type: str, target: str, result: str, message: str = "Operation recorded") -> None:
        level = "ERROR" if result.upper() in {"FAILED", "ERROR"} else "INFO"
        self._emit(level, message, operation_type=operation_type, target=target, result=result)


class OperationLogger:
    def __init__(self, callback: Optional[Callable[[str, bool], None]] = None):
        self.callback = callback
        self.logger = CipherForgeLogger(callback=callback)

    def log(self, message: str, is_error: bool = False, operation_type: str = "GENERAL", target: str = "-", result: Optional[str] = None) -> None:
        if is_error:
            self.logger.log_error(message, operation_type=operation_type, target=target, result=result or "FAILED")
        else:
            self.logger.log_info(message, operation_type=operation_type, target=target, result=result or "SUCCESS")
