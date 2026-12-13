"""APK Security Scanner: find leaked secrets and insecure settings in Android apps."""

__version__ = "1.0.0"

from .scanner import ScanError, scan_apk  # noqa: E402

__all__ = ["scan_apk", "ScanError", "__version__"]
