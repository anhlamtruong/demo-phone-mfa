"""Apply the phone-harness 0.3.3 Vision options workaround on this Mac.

Passing a bridged Python dict to VNImageRequestHandler raises
NSInvalidArgumentException on the tested macOS/PyObjC combination. No options
are needed, so use the native nil value instead. Run with the tool's Python.
"""

from importlib.util import find_spec
from pathlib import Path


def main():
    spec = find_spec("phone_harness.ocr")
    if spec is None or spec.origin is None:
        raise SystemExit("Cannot locate phone_harness.ocr in this environment")
    path = Path(spec.origin)
    source = path.read_text()
    before = "NSURL.fileURLWithPath_(path), {})"
    after = "NSURL.fileURLWithPath_(path), None)"
    if before in source:
        path.write_text(source.replace(before, after, 1))
        print("Applied phone-harness Vision OCR options workaround")
    elif after in source:
        print("phone-harness Vision OCR options workaround already applied")
    else:
        print("phone-harness OCR implementation differs; leaving it unchanged")


if __name__ == "__main__":
    main()
